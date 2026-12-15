// VEZHA-37: notification channels and OTP (slice H6).

use crate::*;
use vezha_domain::entities::NotificationChannel;

/// What `insert_notification_channel` did.
pub(crate) enum ChannelInsert {
    Created,
    /// The user already has `EMAIL_UNVERIFIED_CHANNELS_PER_USER` unverified Email channels (VEZHA-201);
    /// nothing was stored.
    CapReached,
}

/// Stores a new notification channel, unless it is an Email channel and its user already has
/// `EMAIL_UNVERIFIED_CHANNELS_PER_USER` unverified Email channels (verified channels and other
/// types are not counted).
///
/// The column set follows the table the database really has (a `config_json` or a `config` column,
/// with or without `created_at`, `verified` and (VEZHA-117) `display_name`), as before VEZHA-201.
///
/// Check and insert are ONE statement (`INSERT ... SELECT ... WHERE count < N`) in a transaction
/// that first takes the user's advisory lock (VEZHA-33 D1; before it, a second statement counted
/// again after the insert and took the new row back when the count was above N). Two creates for one
/// user, on any connection of any replica, serialise on the lock, and the second one's statement
/// starts (and takes its snapshot) after the first one committed: exactly N channels are admitted
/// however many requests arrive together, no row above N is ever visible, and nobody is turned
/// away that fits under the cap. Creates for different users do not wait for each other.
pub(crate) async fn insert_notification_channel(
    conn: &mut pg_pool::PgConn,
    channel: &NotificationChannel,
) -> Result<ChannelInsert, ApiError> {
    let client: &tokio_postgres::Client = conn;
    let has_created_at = column_exists(client, "notification_channels", "created_at").await?;
    let has_verified = column_exists(client, "notification_channels", "verified").await?;
    let has_display_name = column_exists(client, "notification_channels", "display_name").await?;
    let (config_column, config_value) =
        if column_exists(client, "notification_channels", "config_json").await? {
            ("config_json", "$4::text")
        } else if column_exists(client, "notification_channels", "config").await? {
            ("config", "($4::text)::jsonb")
        } else {
            return Err(ApiError::internal(
                0x00060004,
                "notification_channels table is missing config/config_json column",
            ));
        };

    let unverified = false;
    let cap = EMAIL_UNVERIFIED_CHANNELS_PER_USER;
    let mut columns = vec!["id", "user_id", "type", config_column];
    let mut values = vec![
        "$1::uuid".to_string(),
        "$2::uuid".to_string(),
        "$3::text".to_string(),
        config_value.to_string(),
    ];
    let mut params: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = vec![
        &channel.id,
        &channel.user_id,
        &channel.channel_type,
        &channel.config_json,
    ];
    if has_verified {
        columns.push("verified");
        params.push(&unverified);
        values.push(format!("${}::bool", params.len()));
    }
    if has_created_at {
        columns.push("created_at");
        params.push(&channel.created_at);
        values.push(format!("${}::timestamptz", params.len()));
    }
    // VEZHA-117: the display name given at create is stored by this same INSERT (it used to be
    // echoed in the answer and dropped; only PUT display-name stored one). NULL when none was sent.
    if has_display_name {
        columns.push("display_name");
        params.push(&channel.display_name);
        values.push(format!("${}::text", params.len()));
    }
    params.push(&cap);
    // A table without a `verified` column (a shape the start-up script never leaves behind, but
    // this function has always accepted) has no verified channels: every Email channel counts.
    let unverified_only = if has_verified {
        " AND verified = false"
    } else {
        ""
    };
    let sql = format!(
        "INSERT INTO notification_channels ({}) SELECT {} \
         WHERE $3::text <> 'Email' OR (SELECT count(*) FROM notification_channels \
         WHERE user_id = $2::uuid AND type = 'Email'{unverified_only}) < ${}::bigint",
        columns.join(", "),
        values.join(", "),
        params.len()
    );
    let tx = conn
        .begin()
        .await
        .map_err(|err| db_error("failed to begin the notification channel insert", err))?;
    if channel.channel_type == "Email" {
        tx.execute(CHANNEL_USER_LOCK_SQL, &[&channel.user_id])
            .await
            .map_err(|err| db_error("failed to lock the user for a notification channel", err))?;
    }
    let inserted = tx
        .execute(&sql, &params)
        .await
        .map_err(|err| db_error("failed to create notification channel", err))?;
    tx.commit()
        .await
        .map_err(|err| db_error("failed to commit the notification channel insert", err))?;
    Ok(if inserted == 0 {
        ChannelInsert::CapReached
    } else {
        ChannelInsert::Created
    })
}

/// The advisory lock (transaction-scoped, released by the commit or the rollback) that serialises
/// the creation of Email channels of one user (`insert_notification_channel`).
pub(crate) const CHANNEL_USER_LOCK_SQL: &str = "SELECT pg_advisory_xact_lock(\
     hashtextextended('vezha:notification-channels:' || $1::uuid::text, 0))";

pub(crate) async fn create_notification_channel(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<CreateNotificationChannelRequest>,
) -> Result<Json<NotificationChannelResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;

    // VEZHA-127: the type (any ASCII case, stored as `Email` / `Telegram`), the size of the config
    // and the config of that type are decided by `channel_config` before anything is stored. For an
    // Email channel the config is built from the `email` field when it is sent (TASK-039-K: with
    // serde_json, which escapes per RFC 8259). The refusals are fixed texts: nothing the caller
    // submitted is repeated in them.
    let channel_config::ValidChannel {
        channel_type,
        config_json,
    } = channel_config::validate_new_channel(
        &payload.channel_type,
        payload.email.as_deref(),
        &payload.config_json,
    )
    .map_err(|refusal| ApiError::bad_request(refusal.code(), refusal.message()))?;

    let pool = &state.business_db;
    let mut _pool_guard = pool.get().await?;
    ensure_legacy_user_row(&_pool_guard, state.ports.accounts.as_ref(), auth.user_id).await?;
    let channel = NotificationChannel {
        id: Uuid::new_v4(),
        user_id: auth.user_id,
        channel_type: channel_type.to_string(),
        config_json,
        display_name: payload.display_name.clone(),
        verified: false,
        created_at: datetime::now(),
    };
    if let ChannelInsert::CapReached =
        insert_notification_channel(&mut _pool_guard, &channel).await?
    {
        return Err(ApiError::too_many_requests(
            0x0006001A,
            "too many unverified email channels, verify or delete some first",
        ));
    }

    let response = notification_channel_to_response(&channel);
    Ok(Json(response))
}

pub(crate) async fn list_notification_channels(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<NotificationChannelResponse>>, ApiError> {
    let auth = require_user(&headers, &state).await?;

    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let rows = client
        .query(
            // VEZHA-208 S7b-1 QA (F-4): `kind IS NULL` = the legacy rows (Email, Telegram). A channel of a CLUSTER (kind set) is the
            // cluster's, managed under its role checks and audit trail; it is not this user's personal channel even when this user made it.
            "SELECT * FROM notification_channels WHERE user_id = $1 AND kind IS NULL ORDER BY created_at ASC",
            &[&auth.user_id],
        )
        .await
        .map_err(|err| db_error("failed to list notification channels", err))?;

    let channels = rows
        .iter()
        .map(notification_channel_from_row)
        .map(|channel| notification_channel_to_response(&channel))
        .collect();
    Ok(Json(channels))
}

/// VEZHA-126: the ONE ownership decision of the four routes that take a channel id (delete,
/// PUT display-name, send-otp, verify-otp). A channel that exists but belongs to someone else is
/// answered exactly like an unknown id (same status, code and text: there is no existence oracle),
/// for every caller that is not its owner. `channel_owner` is `None` for an unknown id.
/// `platform_admin_may` is the delete route's override, which is pinned and is not given to the
/// other three (a platform admin mailing a code to, or verifying one for, a user's address is an
/// owner decision, see TESTING.md). `not_found_code` is the route's own code for "no such channel",
/// so a route's answer for an unknown id is exactly what it was before.
pub(crate) fn require_channel_owner(
    channel_owner: Option<Uuid>,
    auth: &AuthContext,
    platform_admin_may: bool,
    not_found_code: u64,
) -> Result<(), ApiError> {
    match channel_owner {
        Some(owner) if owner == auth.user_id || (platform_admin_may && auth.is_admin) => Ok(()),
        _ => Err(ApiError::not_found(not_found_code, "channel not found")),
    }
}

/// `require_channel_owner` for a channel row loaded with its `user_id` column: the row of a
/// channel the caller may act on.
pub(crate) fn owned_channel_row(
    row: Option<tokio_postgres::Row>,
    auth: &AuthContext,
    platform_admin_may: bool,
    not_found_code: u64,
) -> Result<tokio_postgres::Row, ApiError> {
    let owner = row.as_ref().map(|row| row.get::<_, Uuid>("user_id"));
    require_channel_owner(owner, auth, platform_admin_may, not_found_code)?;
    row.ok_or_else(|| ApiError::not_found(not_found_code, "channel not found"))
}

pub(crate) async fn delete_notification_channel(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(channel_id): AxumPath<String>,
) -> Result<StatusCode, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let channel_id = parse_uuid(&channel_id)?;

    let pool = &state.business_db;
    let mut _pool_guard = pool.get().await?;
    let owner_row = _pool_guard
        .query_opt(
            // VEZHA-208 S7b-1 QA (F-4): a cluster channel (kind set) is not deletable here: the creator who left the cluster, or whose
            // role was lowered, must not delete the cluster's pager through the personal route (no role check, no audit row there)
            "SELECT user_id FROM notification_channels WHERE id = $1 AND kind IS NULL",
            &[&channel_id],
        )
        .await
        .map_err(|err| db_error("failed to load channel owner", err))?;
    owned_channel_row(owner_row, &auth, true, 0x00060005)?;

    // VEZHA-201 (TL review): the channel's stored verification code goes with it (an expired
    // code is not purged by anything else, so a channel that was added, mailed and deleted left
    // a row behind). VEZHA-33 D1: the two deletes are ONE transaction, so a channel is never
    // deleted with its code left behind, nor kept when the code cannot be removed.
    let tx = _pool_guard
        .begin()
        .await
        .map_err(|err| db_error("failed to begin the channel delete", err))?;
    tx.execute(
        "DELETE FROM notification_channels WHERE id = $1 AND kind IS NULL",
        &[&channel_id],
    )
    .await
    .map_err(|err| db_error("failed to delete notification channel", err))?;
    tx.execute(
        "DELETE FROM otps WHERE otp_type = 'email_verify' AND subject_id = $1",
        &[&channel_id],
    )
    .await
    .map_err(|err| {
        db_error(
            "failed to remove the verification code of a deleted channel",
            err,
        )
    })?;
    tx.commit()
        .await
        .map_err(|err| db_error("failed to commit the channel delete", err))?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn create_telegram_link(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<TelegramLinkResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let expires_at = datetime::plus_minutes(datetime::now(), 15);
    let token = Uuid::new_v4().simple().to_string();
    let id = Uuid::new_v4();

    // VEZHA-131 (VEZHA-33 D1): the token is stored in the database or the route fails; the
    // in-memory fallback handed out a token that was stored nowhere and could never be redeemed.
    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    // VEZHA-33 D1 QA fix (finding 3): the table does not grow without bound. A bounded sweep of
    // rows that expired more than a day ago (used or not) runs on every mint; a failure of the
    // sweep never fails the mint.
    if let Err(err) = client
        .execute(
            "DELETE FROM telegram_link_tokens WHERE id IN ( \
               SELECT id FROM telegram_link_tokens \
               WHERE expires_at < NOW() - interval '1 day' LIMIT 100 \
               FOR UPDATE SKIP LOCKED)",
            &[],
        )
        .await
    {
        warn!(%err, "failed to sweep expired telegram link tokens");
    }
    // The table holds the SHA-256 of the token, never the token itself (`notify::link_token_hash`).
    let token_hash = notify::link_token_hash(&token);
    client
        .execute(
            "INSERT INTO telegram_link_tokens \
             (id, user_id, token, expires_at) \
             VALUES ($1, $2, $3, $4)",
            &[&id, &auth.user_id, &token_hash, &expires_at],
        )
        .await
        .map_err(|err| db_error("failed to persist telegram link token", err))?;

    Ok(Json(TelegramLinkResponse {
        token,
        expires_at: to_rfc3339(expires_at),
    }))
}

#[derive(Deserialize)]
pub(crate) struct VerifyOtpRequest {
    pub(crate) otp: String,
}

/// How many guesses one emailed verification code allows (VEZHA-102). Once a code has been
/// compared this many times, every later attempt is refused (429, `0x00060018`) until a new
/// `send-otp` stores a fresh code (which also resets the count). A product parameter: raising
/// it makes the 6-digit code easier to walk, lowering it makes a mistyped code costlier.
pub(crate) const EMAIL_VERIFY_MAX_ATTEMPTS: i32 = 5;

/// What `take_email_verify_attempt` found for a `verify-otp` attempt.
pub(crate) enum VerifyAttempt {
    /// An attempt was taken: the stored code to compare with the one sent, and how many attempts
    /// this code has taken now (this one included).
    Compare(String, i32),
    /// The code has not expired but its `EMAIL_VERIFY_MAX_ATTEMPTS` attempts are used up.
    UsedUp,
    /// The channel has no code, or the code has expired.
    NoCode,
}

/// Takes one of the attempts of the channel's stored verification code. Every attempt, right or
/// wrong, takes one.
///
/// ONE statement checks and counts: concurrent attempts serialise on the row and each re-checks
/// `attempts < N` after the one before it committed, so at most N guesses are ever compared per
/// code however many arrive at once or through however many connections or replicas (a
/// read-then-write here would let every parallel guess see the old count). A used-up code stays
/// stored: the resend guard of `send-otp` reads its expiry from the row (VEZHA-33 D1: there
/// is no in-memory copy any more), so a lock-out does not let anyone request a new code earlier
/// than the guard allows.
///
/// Whether the code is used up is decided here, before any comparison, so a lock-out is answered
/// the same way for the right code and for a wrong one.
pub(crate) async fn take_email_verify_attempt(
    client: &tokio_postgres::Client,
    channel_id: Uuid,
) -> Result<VerifyAttempt, ApiError> {
    let now = datetime::now();
    let row = client
        .query_opt(
            "UPDATE otps SET attempts = attempts + 1 \
             WHERE otp_type = 'email_verify' AND subject_id = $1 \
             AND expires_at > $2 AND attempts < $3 \
             RETURNING otp, attempts",
            &[&channel_id, &now, &EMAIL_VERIFY_MAX_ATTEMPTS],
        )
        .await
        .map_err(|e| db_error("failed to record verification attempt", e))?;
    if let Some(row) = row {
        return Ok(VerifyAttempt::Compare(row.get("otp"), row.get("attempts")));
    }
    // Nothing was taken. Told apart only so the owner of the channel can be told to ask for a
    // new code; the count only goes down through a new code, so reading it afterwards is safe.
    let used_up = client
        .query_opt(
            "SELECT 1 FROM otps \
             WHERE otp_type = 'email_verify' AND subject_id = $1 \
             AND expires_at > $2 AND attempts >= $3",
            &[&channel_id, &now, &EMAIL_VERIFY_MAX_ATTEMPTS],
        )
        .await
        .map_err(|e| db_error("failed to read verification attempts", e))?;
    Ok(if used_up.is_some() {
        VerifyAttempt::UsedUp
    } else {
        VerifyAttempt::NoCode
    })
}

// ---- VEZHA-201: caps on the abuse of email verification -----------------------------------
//
// VEZHA-102 limits the guesses at ONE code. Nothing limited how many codes, channels or
// addresses one member could use, so the platform could be made to mail a third party's address
// again and again, and the 6-digit codes could be walked across channels. Three product
// parameters, one constant each (the numbers are the ticket's own examples); raising one makes
// the abuse it caps cheaper, lowering one makes a legitimate retry costlier:
//
// 1. per DESTINATION ADDRESS, across channels and users: at most this many verification mails
//    an hour and a day (a sliding window, counted in the database, so every replica agrees).
pub(crate) const EMAIL_VERIFY_SENDS_PER_ADDRESS_PER_HOUR: i64 = 3;

pub(crate) const EMAIL_VERIFY_SENDS_PER_ADDRESS_PER_DAY: i64 = 10;

/// 2. per USER: at most this many unverified Email channels (verified and non-Email channels
///    are not counted).
pub(crate) const EMAIL_UNVERIFIED_CHANNELS_PER_USER: i64 = 10;

/// 3. per CHANNEL, over its lifetime and across all of its codes: this many failed verifications,
///    then its verification is locked for `EMAIL_VERIFY_LOCK_SECONDS`.
pub(crate) const EMAIL_VERIFY_LIFETIME_FAILURES: i32 = 25;

pub(crate) const EMAIL_VERIFY_LOCK_SECONDS: i64 = 24 * 60 * 60;

/// 4. per USER (TL review): at most this many verification mails a day on its behalf, whatever the
///    addresses. The per-address cap cannot bound distinct addresses (the QA mailed 1,500 of them
///    from one account) or spellings of one mailbox that no key can fold; this one does, and with
///    it the guesses an account can make in a day (30 codes x 5 guesses = 150 of 900,000).
pub(crate) const EMAIL_VERIFY_SENDS_PER_USER_PER_DAY: i64 = 30;

/// The key of a destination address in `email_verification_sends`: the SHA-256 (hex) of the
/// MAILBOX the mail goes to, folded by `canonical_mailbox`. The sender parses the stored text as a
/// mailbox with the very parser used here (`vezha_adapter_smtp::parse_mailbox`), so `Name <a@x.test>` and
/// `Other <a@x.test>` (the channel route only wants an `@` and a `.`) are mailed at `a@x.test` and
/// must share its allowance: the key is the address part of what the mail is addressed to (VEZHA-201
/// QA: keyed on the raw text, every display name was another address and the per-address cap was open
/// to anyone). Text that does not parse as a mailbox is never mailed; it is keyed as it stands
/// (trimmed, lower-cased).
pub(crate) fn email_verify_address_key(address: &str) -> String {
    use sha2::Digest;
    let trimmed = address.trim();
    let canonical = match vezha_adapter_smtp::parse_mailbox(trimmed) {
        Some(mailbox) => canonical_mailbox(&mailbox.user, &mailbox.domain),
        None => trimmed.to_lowercase(),
    };
    hex::encode(Sha256::digest(canonical.as_bytes()))
}

/// The mailbox as the per-address cap sees it (the KEY only: the stored address and the mail's
/// recipient are never changed). Lower case, and the spellings of one mailbox that cost nothing
/// to write are folded, because each would otherwise be an address of its own with its own
/// allowance (VEZHA-201 TL review: `victim+1@`, `victim+2@`, ... was 40 mails in 5 s):
/// the quotes of a quoted local part (`"a"@x.test` is `a@x.test` to every mail server), a `+tag`
/// (everything from the first `+`, unless the `+` starts the local part), and, for Gmail only,
/// the dots of the local part and the `googlemail.com` alias. Over-folding is harmless (a
/// verification mail is delayed, never lost; two real mailboxes `a+x@corp` and `a+y@corp` share an
/// allowance); under-folding is the hole. What is NOT folded, because its meaning belongs to the
/// provider: dots elsewhere, `-tag` or sub-domain addressing (Workspace dots, an owner decision,
/// VEZHA-236); the per-user daily cap (`EMAIL_VERIFY_SENDS_PER_USER_PER_DAY`) bounds those. The
/// Unicode spelling of a domain IS folded to its punycode spelling (`fold_domain`, VEZHA-236).
pub(crate) fn canonical_mailbox(local: &str, domain: &str) -> String {
    let mut domain = fold_domain(domain);
    let mut local = local.to_lowercase();
    let unquoted = local
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .filter(|inner| !inner.contains(['"', '\\']))
        .map(str::to_string);
    if let Some(unquoted) = unquoted {
        local = unquoted;
    }
    if let Some(plus) = local.find('+').filter(|plus| *plus > 0) {
        local.truncate(plus);
    }
    if domain == "gmail.com" || domain == "googlemail.com" {
        domain = "gmail.com".to_string();
        local.retain(|c| c != '.');
    }
    format!("{local}@{domain}")
}

/// The domain of a mailbox as the per-address cap sees it (VEZHA-236): lower case, and a Unicode
/// domain in its ASCII (punycode) spelling, so `bücher.example` and `xn--bcher-kva.example` are one
/// domain (lettre validates a domain with IDNA but keeps the text as written, so without this each
/// spelling of one domain was an address of its own with its own allowance).
///
/// An all-ASCII domain is only lower-cased, exactly as before: no stored key of an ASCII address
/// changes, and an `xn--` label that is not valid punycode stays as it stands (the same key as
/// today). A trailing dot never gets here: the `Mailbox` parser refuses it, so that text is never
/// mailed and is keyed as it stands, as before (the key test pins it). Only a
/// domain with a non-ASCII character goes through IDNA (UTS 46: it folds case, composed and
/// decomposed forms, full-width characters). The raw text is converted, not the lower-cased one,
/// because the UTS 46 mapping is the one that knows the final sigma and the like. A domain IDNA
/// refuses cannot be mailed (lettre refused it too, or `Mailbox` parsing failed and this is never
/// reached) and keeps the lower-cased text, the key it had before.
pub(crate) fn fold_domain(domain: &str) -> String {
    let lower = domain.to_lowercase();
    if lower.is_ascii() {
        return lower;
    }
    idna::domain_to_ascii(domain).unwrap_or(lower)
}

/// What `reserve_email_verify_send` decided.
pub(crate) enum SendReservation {
    /// The send is recorded; it may go ahead.
    Reserved,
    /// The address has had its share of mails in the last hour or day; nothing was recorded. The
    /// seconds until the window that tripped lets its oldest send go (VEZHA-234, `Retry-After`).
    Refused { retry_after_secs: u64 },
}

/// Records one verification mail to `address`, unless the address has already had
/// `EMAIL_VERIFY_SENDS_PER_ADDRESS_PER_HOUR` in the last hour or `..._PER_DAY` in the last day.
///
/// ONE statement checks and records: the row of the address is locked by the upsert and the
/// `WHERE` of its `DO UPDATE` is evaluated again on the latest committed version of the row
/// after a wait, so concurrent sends (from any connection or replica) are admitted one after the
/// other and exactly as many as the caps allow get through. A count followed by an insert would
/// let every parallel send see the old count. The same statement drops the send times older than a day
/// from the row. Rows of addresses idle for a day are then deleted (any send does it; the table
/// is bounded by the addresses mailed in the last day).
///
/// A send counts when it is ATTEMPTED, before the mail is handed to SMTP (and so before the code
/// is stored, which VEZHA-103 moved to after the mail): the attempt is what costs the platform and
/// the address owner something, so a failed delivery is not refunded (the code of a refused mail
/// is no longer stored and does not start the resend guard, but the cap still counts it: a relay
/// that refuses must not be a free probe). `now` is a parameter so the sliding window can be
/// tested without waiting.
pub(crate) async fn reserve_email_verify_send(
    client: &tokio_postgres::Client,
    address: &str,
    now: Timestamp,
) -> Result<SendReservation, ApiError> {
    let key = email_verify_address_key(address);
    reserve_in_send_log(
        client,
        SendLog::Address,
        &key,
        now,
        EMAIL_VERIFY_SENDS_PER_ADDRESS_PER_HOUR,
        EMAIL_VERIFY_SENDS_PER_ADDRESS_PER_DAY,
    )
    .await
}

/// Records one verification mail on behalf of `user_id`, unless the user has already had
/// `EMAIL_VERIFY_SENDS_PER_USER_PER_DAY` in the last day (the same single statement as the
/// per-address cap; the hourly bound is the daily one, so only the day counts). The cap that bounds
/// what no address key can: distinct addresses, and spellings of one mailbox that are not folded.
pub(crate) async fn reserve_user_verify_send(
    client: &tokio_postgres::Client,
    user_id: Uuid,
    now: Timestamp,
) -> Result<SendReservation, ApiError> {
    reserve_in_send_log(
        client,
        SendLog::User,
        &user_id,
        now,
        EMAIL_VERIFY_SENDS_PER_USER_PER_DAY,
        EMAIL_VERIFY_SENDS_PER_USER_PER_DAY,
    )
    .await
}

/// Gives back the reservation `reserve_user_verify_send` made at `now`: the user's allowance
/// counts the mails that were really attempted, not the sends the per-address cap then refused (or
/// a third party that used up an address would also use up the allowance of the person who keeps
/// trying to verify it). Best effort: a failure keeps the reservation, which only costs the user.
pub(crate) async fn refund_user_verify_send(
    client: &tokio_postgres::Client,
    user_id: Uuid,
    now: Timestamp,
) {
    if let Err(e) = client
        .execute(
            // Exactly ONE entry of that time (array_remove would take every equal one).
            "UPDATE email_verification_user_sends SET sent_at = ARRAY( \
               SELECT t FROM unnest(sent_at) WITH ORDINALITY AS u(t, n) \
               WHERE n IS DISTINCT FROM (SELECT min(v.n) FROM unnest(sent_at) WITH ORDINALITY AS v(t, n) \
                                         WHERE v.t = $2::timestamptz) \
               ORDER BY n) \
             WHERE user_id = $1",
            &[&user_id, &now],
        )
        .await
    {
        warn!(%e, "failed to give back a verification-mail reservation");
    }
}

/// The two send logs: one row per destination address (key: hash of its mailbox) and one per user
/// (key: the user id). The same shape and the same rules; only the names and the key differ.
#[derive(Clone, Copy)]
pub(crate) enum SendLog {
    Address,
    User,
}

impl SendLog {
    /// (table, key column): fixed literals, never built from input.
    pub(crate) fn names(self) -> (&'static str, &'static str) {
        match self {
            SendLog::Address => ("email_verification_sends", "address_hash"),
            SendLog::User => ("email_verification_user_sends", "user_id"),
        }
    }
}

pub(crate) async fn reserve_in_send_log(
    client: &tokio_postgres::Client,
    log: SendLog,
    key: &(dyn tokio_postgres::types::ToSql + Sync),
    now: Timestamp,
    per_hour: i64,
    per_day: i64,
) -> Result<SendReservation, ApiError> {
    let (table, key_column) = log.names();
    let hour_ago = datetime::minus_seconds(now, SEND_LOG_HOUR_SECS);
    let day_ago = datetime::minus_seconds(now, SEND_LOG_DAY_SECS);
    // VEZHA-234: the same statement also reads, from the log as it stood when the statement began
    // (`prior`: one aggregate row whether or not the key has a row), how many sends each window
    // counts and the oldest of them, so a refusal can say when the window that tripped lets one
    // go. No second round trip, and the decision is still the upsert's `WHERE` alone: the CTE only
    // informs the wait.
    let row = client
        .query_one(
            &format!(
                "WITH prior AS ( \
                   SELECT count(*) FILTER (WHERE t > $3::timestamptz) AS hour_count, \
                          min(t) FILTER (WHERE t > $3::timestamptz) AS hour_oldest, \
                          count(*) FILTER (WHERE t > $4::timestamptz) AS day_count, \
                          min(t) FILTER (WHERE t > $4::timestamptz) AS day_oldest \
                   FROM {table} AS p CROSS JOIN LATERAL unnest(p.sent_at) AS t \
                   WHERE p.{key_column} = $1), \
                 attempt AS ( \
                   INSERT INTO {table} AS s ({key_column}, sent_at, last_sent_at) \
                   VALUES ($1, ARRAY[$2::timestamptz], $2) \
                   ON CONFLICT ({key_column}) DO UPDATE \
                   SET sent_at = array_append(ARRAY(SELECT t FROM unnest(s.sent_at) AS t WHERE t > $4::timestamptz), $2::timestamptz), \
                       last_sent_at = GREATEST(s.last_sent_at, $2::timestamptz) \
                   WHERE (SELECT count(*) FROM unnest(s.sent_at) AS t WHERE t > $3::timestamptz) < $5::bigint \
                     AND (SELECT count(*) FROM unnest(s.sent_at) AS t WHERE t > $4::timestamptz) < $6::bigint \
                   RETURNING 1) \
                 SELECT EXISTS (SELECT 1 FROM attempt) AS reserved, \
                        prior.hour_count, prior.hour_oldest, prior.day_count, prior.day_oldest \
                 FROM prior"
            ),
            &[key, &now, &hour_ago, &day_ago, &per_hour, &per_day],
        )
        .await
        .map_err(|e| db_error("failed to record verification mail", e))?;
    // Housekeeping, not part of the decision: a failure here costs nothing but a longer table.
    if let Err(e) = client
        .execute(
            &format!("DELETE FROM {table} WHERE last_sent_at < $1"),
            &[&day_ago],
        )
        .await
    {
        warn!(%e, "failed to purge old verification-mail records");
    }
    if row.get::<_, bool>("reserved") {
        return Ok(SendReservation::Reserved);
    }
    let hour_count: i64 = row.get("hour_count");
    let day_count: i64 = row.get("day_count");
    let hour_oldest: Option<Timestamp> = row.get("hour_oldest");
    let day_oldest: Option<Timestamp> = row.get("day_oldest");
    Ok(SendReservation::Refused {
        retry_after_secs: send_log_retry_after_secs(
            now,
            hour_oldest.filter(|_| hour_count >= per_hour),
            day_oldest.filter(|_| day_count >= per_day),
            hour_oldest,
            day_oldest,
        ),
    })
}

/// The window of the hourly and of the daily cap, in seconds.
pub(crate) const SEND_LOG_HOUR_SECS: i64 = 60 * 60;

pub(crate) const SEND_LOG_DAY_SECS: i64 = 24 * 60 * 60;

/// `Retry-After` of a refused send (VEZHA-234): the seconds until the OLDEST send the window that
/// tripped counts leaves that window, rounded up, at least 1. `hour_tripped` / `day_tripped` hold
/// that window's oldest counted send when its cap is reached, else `None`; when both are, the
/// larger wait wins (a send is admitted only with both windows below their caps). The caps keep a
/// window at or below its cap, so the oldest send is the one whose leaving frees a place.
///
/// Neither tripped (the upsert refused although the snapshot of the same statement counted below
/// both caps: a concurrent send committed in between): the wait is the shorter of the windows'
/// oldest sends, so never more than the truth, and 1 s when the log holds nothing older.
pub(crate) fn send_log_retry_after_secs(
    now: Timestamp,
    hour_tripped: Option<Timestamp>,
    day_tripped: Option<Timestamp>,
    hour_oldest: Option<Timestamp>,
    day_oldest: Option<Timestamp>,
) -> u64 {
    let wait = |oldest: Timestamp, window_secs: i64| -> u64 {
        let remaining_ms = window_secs * 1000 - datetime::millis_between(now, oldest);
        u64::try_from((remaining_ms + 999).div_euclid(1000)).unwrap_or(0)
    };
    let tripped = [
        hour_tripped.map(|oldest| wait(oldest, SEND_LOG_HOUR_SECS)),
        day_tripped.map(|oldest| wait(oldest, SEND_LOG_DAY_SECS)),
    ];
    let secs = tripped.into_iter().flatten().max().unwrap_or_else(|| {
        [
            hour_oldest.map(|oldest| wait(oldest, SEND_LOG_HOUR_SECS)),
            day_oldest.map(|oldest| wait(oldest, SEND_LOG_DAY_SECS)),
        ]
        .into_iter()
        .flatten()
        .min()
        .unwrap_or(1)
    });
    secs.max(1)
}

/// What `take_lifetime_verify_attempt` found.
pub(crate) enum LifetimeAttempt {
    /// An attempt was taken; the channel's failure count now (this attempt included). The
    /// attempt that reaches `EMAIL_VERIFY_LIFETIME_FAILURES` also starts the lock.
    Taken(i32),
    /// The channel is locked: nothing was taken and nothing may be compared.
    Locked,
}

/// Takes one of the channel's lifetime verification attempts, before the code is compared.
///
/// ONE statement decides: it counts the attempt, starts the 24 h lock when the count reaches
/// `EMAIL_VERIFY_LIFETIME_FAILURES`, and refuses (no row) while a lock is running, so concurrent
/// attempts serialise on the row and exactly that many are ever compared per lock period, however
/// they arrive. A lock that has run out starts a new period at 1. The count is zeroed by a
/// successful verification (`verify_channel_otp`), so what it holds is the number of attempts
/// since the last success, every one of which failed.
pub(crate) async fn take_lifetime_verify_attempt(
    client: &tokio_postgres::Client,
    channel_id: Uuid,
    now: Timestamp,
) -> Result<LifetimeAttempt, ApiError> {
    let locked_until = datetime::plus_seconds(now, EMAIL_VERIFY_LOCK_SECONDS);
    let row = client
        .query_opt(
            "UPDATE notification_channels SET \
               verify_failures = CASE WHEN verify_locked_until IS NULL THEN verify_failures + 1 ELSE 1 END, \
               verify_locked_until = CASE WHEN \
                 (CASE WHEN verify_locked_until IS NULL THEN verify_failures + 1 ELSE 1 END) >= $3::int4 \
                 THEN $2::timestamptz ELSE NULL END \
             WHERE id = $1 AND (verify_locked_until IS NULL OR verify_locked_until <= $4::timestamptz) \
             RETURNING verify_failures",
            &[
                &channel_id,
                &locked_until,
                &EMAIL_VERIFY_LIFETIME_FAILURES,
                &now,
            ],
        )
        .await
        .map_err(|e| db_error("failed to record verification attempt", e))?;
    Ok(match row {
        Some(row) => LifetimeAttempt::Taken(row.get("verify_failures")),
        None => LifetimeAttempt::Locked,
    })
}

/// The refusal for a channel whose lifetime failures are used up. One answer for the right code
/// and a wrong one, for `verify-otp` and `send-otp` alike, and it carries no count and no address.
/// Not `0x00060018`: that answer tells the caller to request a new code, which `send-otp` refuses
/// while the lock runs.
pub(crate) fn email_verify_locked_error() -> ApiError {
    ApiError::too_many_requests(
        0x0006001B,
        "verification is locked for this channel, try again later",
    )
}

#[derive(Serialize)]
pub(crate) struct MessageResponse {
    pub(crate) message: String,
}

/// The right to mail a verification code for one channel (VEZHA-103). Taken before the mail
/// goes out and given back when the value is dropped, on every path out of `send_channel_otp`,
/// the dropping of a cancelled request included.
pub(crate) struct OtpSendSlot {
    pub(crate) in_flight: Arc<std::sync::Mutex<std::collections::HashSet<Uuid>>>,
    pub(crate) channel_id: Uuid,
}

impl OtpSendSlot {
    /// `None` while another send for the channel is on its way.
    pub(crate) fn take(
        in_flight: &Arc<std::sync::Mutex<std::collections::HashSet<Uuid>>>,
        channel_id: Uuid,
    ) -> Option<Self> {
        let mut set = in_flight.lock().unwrap_or_else(|e| e.into_inner());
        set.insert(channel_id).then(|| Self {
            in_flight: Arc::clone(in_flight),
            channel_id,
        })
    }
}

impl Drop for OtpSendSlot {
    fn drop(&mut self) {
        self.in_flight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.channel_id);
    }
}

pub(crate) async fn send_channel_otp(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(channel_id): AxumPath<String>,
) -> Result<Json<MessageResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let channel_id = parse_uuid(&channel_id)?;

    // no mail relay (`SMTP_*` unset or blank): answered BEFORE the channel is read or any guard is touched, as ever (the mailer is the
    // port of VEZHA-36 O4b; `is_configured` is the question the port has for exactly this)
    if !state.ports.mailer.is_configured() {
        return Err(ApiError::internal(
            0x00060009,
            "SMTP not configured".to_string(),
        ));
    }

    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;

    let row = client
        .query_opt(
            "SELECT id, user_id, type, config_json, verified, verify_locked_until \
             FROM notification_channels WHERE id = $1 AND kind IS NULL",
            &[&channel_id],
        )
        .await
        .map_err(|e| db_error("failed to load channel", e))?;
    let row = owned_channel_row(row, &auth, false, 0x0006000B)?;
    let ch_type: String = row.get("type");
    if ch_type != "Email" {
        return Err(ApiError::bad_request(
            0x0006000D,
            "OTP verification only for Email channels",
        ));
    }
    let verified: bool = row.get("verified");
    if verified {
        return Err(ApiError::bad_request(
            0x0006000E,
            "channel already verified",
        ));
    }
    let config_json: String = row.get("config_json");

    // VEZHA-201: a channel whose lifetime failures are used up is not mailed either, or the
    // platform would keep mailing the address for a channel that cannot be verified. (Read from
    // the row loaded above; the verifying side decides atomically, see `take_lifetime_verify_attempt`.)
    let locked_until: Option<Timestamp> = row.get("verify_locked_until");
    if locked_until.is_some_and(|until| until > datetime::now()) {
        return Err(email_verify_locked_error());
    }

    // VEZHA-103: the code is stored only AFTER the relay accepted the mail (below), so the guard
    // below cannot see a send that is still on its way. One send per channel at a time closes that
    // gap: a second request for the channel while one is mailing gets the guard's own answer, and
    // (like any refusal of the guard) takes nothing from the caps. Held until this function ends,
    // however it ends (an error, or the client giving up and the request being dropped), so
    // after the code is stored. Taken BEFORE the guard is read (QA): a request that read the guard
    // while no code was stored and took the slot only after the send ahead of it had stored its
    // code and given the slot back would mail a second code.
    let Some(_send_slot) = OtpSendSlot::take(&state.otp_sends_in_flight, channel_id) else {
        return Err(ApiError::bad_request(
            0x0006000F,
            "verification code already sent, please wait",
        ));
    };

    // Rate limit: check if OTP was sent recently. VEZHA-33 D1: read from the `otps` row itself, the
    // one copy of the code (the in-memory mirror, filled at start, did not see a code another
    // replica had just stored, so the guard was blind across replicas and after a restart).
    if let Some(existing) = client
        .query_opt(
            "SELECT expires_at FROM otps \
             WHERE otp_type = 'email_verify' AND subject_id = $1",
            &[&channel_id],
        )
        .await
        .map_err(|e| db_error("failed to read the verification resend guard", e))?
    {
        let expires_at: Timestamp = existing.get("expires_at");
        let cooldown = datetime::minus_minutes(expires_at, 8);
        if datetime::now() < cooldown {
            return Err(ApiError::bad_request(
                0x0006000F,
                "verification code already sent, please wait",
            ));
        }
    }

    // Extract email from config_json
    let email: String = serde_json::from_str::<serde_json::Value>(&config_json)
        .ok()
        .and_then(|v| v.get("email")?.as_str().map(String::from))
        .ok_or_else(|| ApiError::bad_request(0x00060010, "no email in channel config"))?;

    // VEZHA-201: at most N mails an hour and M a day to one address, whoever asks and through
    // whichever channel, and at most K a day on behalf of one user, whatever the addresses.
    // Recorded before the code is stored and the mail sent, one statement each. The user's
    // allowance is taken first and given back when the address refuses, so a send that mails
    // nobody costs the user nothing; if the address is taken first and the user then refuses, the
    // address would lose an allowance to a mail that was never sent. The answers carry neither the
    // address nor the counts.
    //
    // VEZHA-235, BEFORE those: the platform-wide limits (per source, per recipient domain, and the
    // global daily ceiling; see `verification_mail_guard`), cheapest first. A request they refuse
    // has taken nothing from the user's allowance, and what they took is given back when the
    // user's or the address's cap then refuses the request, so a mail that is never sent does not
    // use up the ceiling everybody shares.
    let guard = &state.verification_mail;
    let now = guard.now();
    let user_id = auth.user_id;
    let source_key = guard.source_key(&state.client_ip, &headers, now);
    let domain_key = verification_mail_guard::recipient_domain_key(&email);
    let permit = guard
        .admit(
            client,
            source_key.as_deref(),
            domain_key.as_deref(),
            user_id,
            now,
        )
        .await?;
    match reserve_user_verify_send(client, user_id, now).await {
        Ok(SendReservation::Reserved) => {}
        Ok(SendReservation::Refused { retry_after_secs }) => {
            guard.release(client, permit).await;
            return Err(ApiError::too_many_requests(
                0x0006001C,
                "too many verification codes requested, try again later",
            )
            .with_retry_after(retry_after_secs));
        }
        Err(e) => {
            guard.release(client, permit).await;
            return Err(e);
        }
    }
    match reserve_email_verify_send(client, &email, now).await {
        Ok(SendReservation::Reserved) => {}
        Ok(SendReservation::Refused { retry_after_secs }) => {
            refund_user_verify_send(client, user_id, now).await;
            guard.release(client, permit).await;
            return Err(ApiError::too_many_requests(
                0x00060019,
                "too many verification codes requested for this address, try again later",
            )
            .with_retry_after(retry_after_secs));
        }
        Err(e) => {
            // Nothing was recorded for the address, nothing is mailed.
            refund_user_verify_send(client, user_id, now).await;
            guard.release(client, permit).await;
            return Err(e);
        }
    }

    let otp = generate_numeric_otp();

    // VEZHA-103: MAIL FIRST, STORE AFTER. A code is valid only once it is stored, so it is stored
    // only once the relay has accepted the mail: a refused, dropped or timed-out delivery leaves no
    // code that nobody received and does not start the resend guard (the user can ask again at
    // once). No rollback is needed, because nothing was written before the mail went out (the pool
    // shares one connection and has no transactions to roll back in).
    //
    // The caps above are NOT given back for a failed delivery (decision, unchanged since
    // VEZHA-201/235: a send counts when it is attempted, see `reserve_email_verify_send`): a relay
    // that refuses or stalls must not be a way to probe or use the platform's mail limits for free.
    // The retry the user can now make at once is therefore paid for like any other attempt.
    //
    // The window the other way round: the relay accepted the mail and storing the code then fails
    // (the database errors, or the client goes away and the request is dropped between the two
    // steps). The user holds a code that is not stored, so it never verifies anything (`verify-otp`
    // reads the stored code only); the answer to a failed store is the usual 500, the resend guard
    // is not started, and asking again mails a new code. The unsafe direction (a valid code nobody
    // received) cannot happen.
    let body = format!(
        "Your Vezha verification code is: {otp}\n\n\
         This code expires in 10 minutes."
    );
    // VEZHA-33 S1, step (f): no pooled connection is held across the mail relay (up to its send
    // timeout): the one used so far is given back, the store below takes one again.
    drop(_pool_guard);
    send_verification_email(
        state.ports.mailer.as_ref(),
        &email,
        "Vezha Email Verification",
        &body,
    )
    .await?;

    let expires_at = datetime::plus_minutes(datetime::now(), 10);

    // Persist OTP
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    client
        .execute(
            "INSERT INTO otps (otp_type, subject_id, otp, expires_at) \
             VALUES ('email_verify', $1, $2, $3) \
             ON CONFLICT (otp_type, subject_id) DO UPDATE \
             SET otp = EXCLUDED.otp, expires_at = EXCLUDED.expires_at, attempts = 0",
            &[&channel_id, &otp, &expires_at],
        )
        .await
        .map_err(|e| db_error("failed to persist OTP", e))?;

    Ok(Json(MessageResponse {
        message: "Verification code sent".to_string(),
    }))
}

pub(crate) async fn verify_channel_otp(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(channel_id): AxumPath<String>,
    Json(payload): Json<VerifyOtpRequest>,
) -> Result<Json<NotificationChannelResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let channel_id = parse_uuid(&channel_id)?;

    let pool = &state.business_db;
    let mut _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;

    // Load channel
    let row = client
        .query_opt(
            "SELECT id, user_id, type, config_json, display_name, \
             verified, created_at, verify_locked_until \
             FROM notification_channels WHERE id = $1 AND kind IS NULL",
            &[&channel_id],
        )
        .await
        .map_err(|e| db_error("failed to load channel", e))?;
    let row = owned_channel_row(row, &auth, false, 0x00060012)?;

    // VEZHA-201: a locked channel is refused before anything is read or counted (no per-code
    // attempt is spent on it), the same for the right code and a wrong one. This read only saves
    // work; the decision that no code is compared once the lifetime failures are used up is the
    // atomic statement below.
    let locked_until: Option<Timestamp> = row.get("verify_locked_until");
    if locked_until.is_some_and(|until| until > datetime::now()) {
        return Err(email_verify_locked_error());
    }

    // A wrong, expired or missing code is answered the same way, so the answer never says
    // whether a code exists. A used-up code is told apart (the caller owns the channel and has to
    // ask for a new code); that is decided before the comparison, so once the limit is reached
    // the right code and a wrong one get the same answer.
    let valid = match take_email_verify_attempt(client, channel_id).await? {
        VerifyAttempt::Compare(code, attempts) => {
            // VEZHA-201: the channel's lifetime failures, taken (and the lock decided) in one
            // statement BEFORE the comparison. Spent after the per-code attempt, so an expired or
            // missing code (nothing is compared) costs no lifetime attempt either.
            let failures =
                match take_lifetime_verify_attempt(client, channel_id, datetime::now()).await? {
                    LifetimeAttempt::Taken(failures) => failures,
                    LifetimeAttempt::Locked => return Err(email_verify_locked_error()),
                };
            let right = constant_time_eq(code.as_bytes(), payload.otp.as_bytes());
            if !right && failures >= EMAIL_VERIFY_LIFETIME_FAILURES {
                // Once per lock (the attempt that starts it); the code is never logged.
                warn!(
                    %channel_id,
                    user_id = %auth.user_id,
                    failures,
                    "email verification locked for 24 h after repeated wrong codes"
                );
            }
            if !right && attempts >= EMAIL_VERIFY_MAX_ATTEMPTS {
                // Once per code (the attempt that used it up), so a guesser cannot flood the
                // log; the code itself is never logged.
                warn!(
                    %channel_id,
                    user_id = %auth.user_id,
                    attempts,
                    "email verification code used up by wrong guesses; the channel needs a new code"
                );
            }
            right
        }
        VerifyAttempt::UsedUp => {
            return Err(ApiError::too_many_requests(
                0x00060018,
                "too many attempts, request a new verification code",
            ));
        }
        VerifyAttempt::NoCode => false,
    };

    if !valid {
        return Err(ApiError::bad_request(
            0x00060014,
            "invalid or expired verification code",
        ));
    }

    // Mark channel as verified (and clear its lifetime failures and lock, VEZHA-201) and consume
    // the code: VEZHA-33 D1, ONE transaction. A code that cannot be consumed no longer leaves a
    // verified channel behind it (it used to: the result of the delete was ignored).
    let tx = _pool_guard
        .begin()
        .await
        .map_err(|e| db_error("failed to begin the channel verification", e))?;
    tx.execute(
        "UPDATE notification_channels SET verified = true, \
         verify_failures = 0, verify_locked_until = NULL \
         WHERE id = $1",
        &[&channel_id],
    )
    .await
    .map_err(|e| db_error("failed to verify channel", e))?;
    tx.execute(
        "DELETE FROM otps \
         WHERE otp_type = 'email_verify' AND subject_id = $1",
        &[&channel_id],
    )
    .await
    .map_err(|e| db_error("failed to consume the verification code", e))?;
    tx.commit()
        .await
        .map_err(|e| db_error("failed to commit the channel verification", e))?;

    // Return updated channel
    let ch_type: String = row.get("type");
    let config_json: String = row.get("config_json");
    let display_name: Option<String> = row.try_get("display_name").ok().flatten();
    let created_at: Timestamp = row.get("created_at");

    Ok(Json(NotificationChannelResponse {
        id: channel_id.to_string(),
        user_id: auth.user_id.to_string(),
        channel_type: ch_type,
        config_json,
        display_name,
        verified: true,
        created_at: to_rfc3339(created_at),
    }))
}

// ── TASK-029-E: Notification channel display-name ───────────────

pub(crate) async fn update_channel_display_name(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(channel_id): AxumPath<String>,
    Json(payload): Json<UpdateChannelDisplayNameRequest>,
) -> Result<Json<NotificationChannelResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let channel_id = parse_uuid(&channel_id)?;

    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let row = client
        .query_opt(
            "UPDATE notification_channels SET display_name = $3 \
             WHERE id = $1 AND user_id = $2 AND kind IS NULL \
             RETURNING id, user_id, type, config_json, display_name, \
                       verified, created_at",
            &[&channel_id, &auth.user_id, &payload.display_name],
        )
        .await
        .map_err(|e| db_error("failed to update channel", e))?
        // the UPDATE only matches the caller's own channel (`AND user_id`), so an unknown id
        // and someone else's channel are the one refusal here, built like the other routes'
        // (VEZHA-126)
        .ok_or_else(|| ApiError::not_found(0x00060015, "channel not found"))?;
    let channel = notification_channel_from_row(&row);
    Ok(Json(notification_channel_to_response(&channel)))
}
