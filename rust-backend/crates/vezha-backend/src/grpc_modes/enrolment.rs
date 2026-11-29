use super::*;

/// The owner gate of the agent side (VEZHA-163): ONE question, asked by every way in (the join,
/// the reconnect, the hello) and by the 30 s refresh of a live stream. `None` means the id names
/// no cluster or server: there is no owner to judge, and the caller's own check answers as it
/// always did. Only an `Active` owner (`owner_standing::OwnerState::may_run_agents`) lets an
/// agent through; the state is read from the database every time (nothing is cached), so an
/// owner who is restored is let through by the next call.
///
/// The reason a caller sees is never the state: join and reconnect answer like a wrong code (the
/// caller is not authenticated as the owner, so the answer must not tell a blocked owner from a
/// mistyped code), the hello answers `CLUSTER_DISABLED` without the cause. The state goes to the
/// log only.
pub(super) fn owner_gate(
    standing: Option<vezha_domain::access::OwnerStanding>,
    what: &str,
    id: Uuid,
) -> bool {
    match standing {
        None => true,
        Some(standing) if standing.state.may_run_agents() => true,
        Some(standing) => {
            // An owner who is out has every agent retrying every few seconds (and a human's
            // joins): one line per window, counting what it held back (the `LogGate` of
            // VEZHA-213), not one line per refusal.
            if let Some(held_back) =
                OWNER_REFUSED_WARN.admit(std::time::Instant::now(), OWNER_REFUSED_WARN_WINDOW)
            {
                warn!(
                    %id,
                    what,
                    owner_state = standing.state.label(),
                    similar_refusals_held_back = held_back,
                    "owner may not run agents: refused"
                );
            }
            false
        }
    }
}

/// Bounds the refusal warning of [`owner_gate`]: one line per window for the whole process.
static OWNER_REFUSED_WARN: crate::log_gate::LogGate = crate::log_gate::LogGate::new();
const OWNER_REFUSED_WARN_WINDOW: StdDuration = StdDuration::from_secs(60);

/// [`owner_gate`] for a cluster (join). A failing lookup is the database failure of every other
/// failing statement (fail closed: the caller stops, nothing is created).
pub(super) async fn cluster_owner_may_run_agents(
    db: &Client,
    cluster_id: Uuid,
) -> Result<bool, Status> {
    let standing = crate::owner_standing::read_owner_of_cluster(db, cluster_id)
        .await
        .map_err(db_status)?;
    Ok(owner_gate(standing, "cluster", cluster_id))
}

/// [`owner_gate`] for a server (reconnect, hello, and the refresh of a live stream).
pub(super) async fn server_owner_may_run_agents(
    db: &Client,
    server_id: Uuid,
) -> Result<bool, Status> {
    let standing = crate::owner_standing::read_owner_of_server(db, server_id)
        .await
        .map_err(db_status)?;
    Ok(owner_gate(standing, "server", server_id))
}

/// The hello of a server whose owner may not run agents: the existing `CLUSTER_DISABLED` reason,
/// and a text that does not say which state the owner is in.
pub(super) fn cluster_disabled_welcome() -> grpc::Welcome {
    let mut welcome = rejected_welcome("Cluster disabled");
    welcome.rejection_reason = grpc::RejectionReason::ClusterDisabled as i32;
    welcome
}

pub(super) fn rejected_welcome(message: &str) -> grpc::Welcome {
    rejected_welcome_with(grpc::RejectionReason::ServerNotFound, message)
}

fn rejected_welcome_with(reason: grpc::RejectionReason, message: &str) -> grpc::Welcome {
    grpc::Welcome {
        admission: 2,
        rejection_reason: reason as i32,
        rejection_message: message.to_string(),
        ingest_mode: 0,
        ignore_reasons: Vec::new(),
        effective_license: 0,
        license_expires_at: None,
        ip_mismatch_policy: 0,
        effective_ip: String::new(),
        pinned_ip: String::new(),
        metric_config: None,
    }
}

/// How many guesses one join or reconnect code allows (VEZHA-165), the same number as the
/// emailed channel code of VEZHA-102 (`EMAIL_VERIFY_MAX_ATTEMPTS`). Once a stored code has
/// been compared this many times it is locked: every later attempt is refused, the right code
/// included, until the mint routes (`generate_join_otp` / `generate_reconnect_otp`) store a
/// NEW code, which resets the count, or `ENROLMENT_LOCK_COOLDOWN_SECONDS` (default 60) have
/// passed since the guess that used it up (VEZHA-230: the lock expires by itself, so knowing
/// an id is no longer enough to keep a code locked for good). A product parameter, still to
/// be confirmed by the owner: raising it makes the 6-digit code easier to walk (each stored
/// code gives a guesser this many chances in 900 000 per cooldown), lowering it makes a
/// mistyped code, or an agent that retries after a network error, costlier.
pub(crate) const ENROLMENT_OTP_MAX_ATTEMPTS: i32 = 5;

/// The two enrolment code kinds. Each lives in its own legacy table, keyed by the thing it
/// enrols into (a cluster for a join code, a server for a reconnect code).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EnrolmentOtp {
    Join,
    Reconnect,
}

impl EnrolmentOtp {
    /// ONE statement checks and counts. Concurrent attempts serialise on the row and each
    /// re-checks `attempts < N` after the one before it committed, so at most N guesses are
    /// ever compared per stored code however many arrive at once, through however many
    /// connections or replicas (a read followed by a write would let every parallel guess
    /// see the old count). An expired code, a locked code and a missing row all return no
    /// row, and nothing is ever inserted here.
    ///
    /// The lock expires by itself (VEZHA-230): `last_attempt_at` is the time of the last
    /// counted guess, a code with `attempts >= N` is locked until `$4` seconds after it, and the
    /// first guess after that starts the count again (`attempts` becomes 1, the SET reads the
    /// row as it was before the statement). A refused guess changes nothing, so it cannot renew
    /// a lock. A used-up row with no `last_attempt_at` (locked by a build older than this
    /// column) is treated as expired: the cost of the upgrade is one early unlock. Parameters:
    /// `$1` subject, `$2` now (the application's clock, as for `expires_at`), `$3` the limit,
    /// `$4` the cooldown in seconds.
    ///
    /// VEZHA-233: a code of the new format (`char_length(otp) = $6`, 12 characters) takes `$5`
    /// (1000) guesses and is then DEAD: no cooldown renews it, only a new mint (or its expiry)
    /// ends it. The 6-digit codes still stored keep `$3` and the cooldown. The choice is made in
    /// this one statement, from the stored code, so the count is exact under parallel guesses.
    fn take_attempt_sql(self) -> &'static str {
        match self {
            EnrolmentOtp::Join => {
                "UPDATE cluster_join_otps \
                 SET attempts = CASE WHEN char_length(otp) <> $6 AND attempts >= $3 \
                                     THEN 1 ELSE attempts + 1 END, \
                     last_attempt_at = $2 \
                 WHERE cluster_id = $1 AND expires_at > $2 \
                   AND (attempts < CASE WHEN char_length(otp) = $6 THEN $5::INTEGER ELSE $3::INTEGER END \
                        OR (char_length(otp) <> $6 \
                            AND (last_attempt_at IS NULL \
                                 OR last_attempt_at + $4::BIGINT * interval '1 second' <= $2))) \
                 RETURNING otp, attempts"
            }
            EnrolmentOtp::Reconnect => {
                "UPDATE server_reconnect_otps \
                 SET attempts = CASE WHEN char_length(otp) <> $6 AND attempts >= $3 \
                                     THEN 1 ELSE attempts + 1 END, \
                     last_attempt_at = $2 \
                 WHERE server_id = $1 AND expires_at > $2 \
                   AND (attempts < CASE WHEN char_length(otp) = $6 THEN $5::INTEGER ELSE $3::INTEGER END \
                        OR (char_length(otp) <> $6 \
                            AND (last_attempt_at IS NULL \
                                 OR last_attempt_at + $4::BIGINT * interval '1 second' <= $2))) \
                 RETURNING otp, attempts"
            }
        }
    }
}

/// What taking one attempt of a stored enrolment code found.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum EnrolmentAttempt {
    /// An attempt was taken: the stored code to compare with the one sent, and how many
    /// attempts this code has taken now (this one included).
    Compare(String, i32),
    /// Nothing was taken: no code, an expired code, or a code whose attempts are used up.
    /// Deliberately not told apart: the caller answers all three the same way.
    Refused,
}

/// Takes one of the attempts of the stored code of `subject` (a cluster id for a join code,
/// a server id for a reconnect code). Every attempt, right or wrong, takes one; an attempt
/// that is refused takes none. Whether the code is used up is decided here, in the
/// statement, before any comparison, so a lock-out is answered the same way for the right
/// code and for a wrong one. `now` is the application's clock (the caller reads it once per
/// request; tests pass their own), `cooldown_seconds` how long a used-up code stays locked.
pub(crate) async fn take_enrolment_otp_attempt(
    client: &Client,
    kind: EnrolmentOtp,
    subject: Uuid,
    now: Timestamp,
    cooldown_seconds: i64,
) -> Result<EnrolmentAttempt, Status> {
    let row = client
        .query_opt(
            kind.take_attempt_sql(),
            &[
                &subject,
                &now,
                &ENROLMENT_OTP_MAX_ATTEMPTS,
                &cooldown_seconds,
                &crate::enrolment_code::NEW_FORMAT_MAX_ATTEMPTS,
                &crate::enrolment_code::CODE_LEN_SQL,
            ],
        )
        .await
        .map_err(db_status)?;
    Ok(match row {
        Some(row) => EnrolmentAttempt::Compare(row.get("otp"), row.get("attempts")),
        None => EnrolmentAttempt::Refused,
    })
}

/// Takes an attempt of the stored code and compares it with `otp` in constant time.
/// `Ok(false)` for a wrong, expired, unknown and locked code alike.
async fn validate_enrolment_otp(
    client: &Client,
    kind: EnrolmentOtp,
    subject: Uuid,
    otp: &str,
    now: Timestamp,
    cooldown_seconds: i64,
) -> Result<bool, Status> {
    let EnrolmentAttempt::Compare(saved_otp, attempts) =
        take_enrolment_otp_attempt(client, kind, subject, now, cooldown_seconds).await?
    else {
        return Ok(false);
    };
    // What a person typed (VEZHA-233): case, hyphens, spaces and the Crockford look-alikes are
    // folded away HERE, because the agent passes the typed string through. The comparison is
    // still the constant-time one, on the normalised input against the raw stored code.
    let otp = crate::enrolment_code::normalize(otp);
    let right = crate::constant_time_eq(saved_otp.as_bytes(), otp.as_bytes());
    if !right && attempts >= crate::enrolment_code::attempt_limit_for(&saved_otp) {
        // Once per stored code (the guess that used it up), so a guesser cannot flood the
        // log; the submitted and the stored code are never logged. The owner can see an
        // attack on the subject here.
        warn!(
            kind = ?kind,
            subject = %subject,
            attempts,
            cooldown_seconds,
            "{}",
            used_up_warning(&saved_otp)
        );
    }
    Ok(right)
}

/// The text of the warning of a code that wrong guesses used up. A 6-digit code still stored is
/// locked until the cooldown ends; a code of the new format has no cooldown (VEZHA-233): it is dead
/// until a new code is made or it expires.
pub(crate) fn used_up_warning(stored: &str) -> &'static str {
    if crate::enrolment_code::attempt_limit_for(stored)
        == crate::enrolment_code::NEW_FORMAT_MAX_ATTEMPTS
    {
        "enrolment code used up by wrong guesses; it is dead until a new code is made or it expires"
    } else {
        "enrolment code used up by wrong guesses; it is locked until the cooldown ends or a new code is made"
    }
}

pub(crate) async fn validate_join_otp(
    client: &Client,
    cluster_id: Uuid,
    otp: &str,
    now: Timestamp,
    cooldown_seconds: i64,
) -> Result<bool, Status> {
    validate_enrolment_otp(
        client,
        EnrolmentOtp::Join,
        cluster_id,
        otp,
        now,
        cooldown_seconds,
    )
    .await
}

pub(crate) async fn validate_reconnect_otp(
    client: &Client,
    server_id: Uuid,
    otp: &str,
    now: Timestamp,
    cooldown_seconds: i64,
) -> Result<bool, Status> {
    validate_enrolment_otp(
        client,
        EnrolmentOtp::Reconnect,
        server_id,
        otp,
        now,
        cooldown_seconds,
    )
    .await
}

pub(super) async fn fetch_cluster_info(
    client: &Client,
    cluster_id: Uuid,
) -> Result<(String, Uuid), Status> {
    let row = client
        .query_opt(
            "SELECT name, owner_id FROM clusters WHERE id = $1",
            &[&cluster_id],
        )
        .await
        .map_err(db_status)?;
    let Some(record) = row else {
        return Err(fixed(Code::NotFound, "[0x000C000A] Cluster not found"));
    };
    Ok((record.get("name"), record.get("owner_id")))
}

/// What `redeem_join_otp` needs to spend a join code and create the server it enrols.
pub(super) struct JoinRedeem<'a> {
    pub(super) cluster_id: Uuid,
    /// The code the caller sent (already compared with the stored one by the code check).
    pub(super) otp: &'a str,
    /// The application's clock of the request, the one the code check expired the code with.
    pub(super) now: Timestamp,
    pub(super) server_id: Uuid,
    /// The cluster owner, customer and creator of the trial licence.
    pub(super) owner_id: Uuid,
    pub(super) hostname: &'a str,
    pub(super) os: &'a str,
}

/// The statement of `redeem_join_otp`. Parameters: `$1` cluster, `$2` the code, `$3` now, `$4`
/// server id, `$5` hostname, `$6` owner, `$7` licence id, `$8` assignment id, and, for the full
/// column list only, `$9` os.
///
/// ONE statement, so the whole join is one atomic unit without a transaction (the pool's single
/// connection is shared by every task, a `BEGIN` on it would capture their statements, VEZHA-166):
///
/// * `claimed` is `DELETE ... RETURNING` of the stored code, matched on the code itself and on
///   its expiry. Concurrent redeems of one code queue on the row lock; the ones that come second
///   re-read the row after the first committed, find it gone and claim nothing, through any
///   number of connections or replicas. A code that was replaced by a new mint in the meantime
///   does not match the old text and is not claimed.
/// * the cluster's row is locked (`FOR KEY SHARE`, the lock the server's foreign key takes anyway)
///   BEFORE the code's row, the order of a cluster deletion (the cluster row first, then the
///   cascade to its code): the sub-select is an uncorrelated InitPlan, evaluated before the
///   DELETE reads its first row. With the opposite order a join and a deletion of the same
///   cluster waited for each other and Postgres ended the cycle after 1 s by aborting one side
///   (the join with the generic failure). A cluster that is gone (or deleted while the join
///   waited) locks nothing, claims nothing and is answered like a used code.
/// * every later step reads FROM the one before it, so with nothing claimed nothing is inserted,
///   and an error in any step (the server row, the licence, its assignment) undoes the claim
///   with it: the code stays usable and no half-created server is left.
/// * `spent_unified` deletes the unified `otps` row of the cluster (`cluster_join`, the one the
///   web route writes next to the legacy row) in the same statement, and only for a claimed code
///   (VEZHA-167): a spent code is gone from both tables, and a refused attempt touches neither.
///   Other `otps` rows (another type, another subject) are not matched.
/// * `audit` writes the ONE `AgentEnroll` row of the join (VEZHA-167), read FROM the claim and
///   the assignment: it exists if and only if the join happened, with the server as the actor
///   (`actor_type = 'Agent'`, `actor_id` is NOT NULL) and the cluster; the metadata is the two
///   ids, never the code. A failing audit insert fails the statement (nothing is written, the
///   code stays usable), the policy of the audit CTEs of the web writes (VEZHA-106).
///
/// * `new_license` is the customer's free 30-day Total trial, minted AT MOST ONCE per owner
///   (VEZHA-164, an orchestrator default pending the owner's veto, see TESTING.md): only when
///   the owner has no licence marked `is_trial`, past or present, in any state (a trial of a
///   deleted server counts). The partial unique index `idx_licenses_one_trial_per_customer`
///   backs it: of two joins that race, the one that meets the other's row mints nothing
///   (`ON CONFLICT DO NOTHING`), never fails, and its server is created without a licence
///   (unlicensed until an admin issues one). The step reads and inserts licence rows only, it
///   takes no lock on the cluster or the code, so the lock order above is untouched. The
///   assignment follows the licence, so the trial is bound to this one server.
///   `audit` reads from the server alone: a join without a trial is still a join.
///
/// The one row returned (the server's id, the licence's and the assignment's ids, both NULL
/// when no trial was minted) exists if and only if the code was claimed.
pub(super) fn redeem_join_otp_sql(full_columns: bool) -> String {
    // The trial's dates come from the database, never from the application's clock (VEZHA-180:
    // every licence check compares with the database's `CURRENT_DATE`, so a trial dated by the
    // application is "not yet started" or a day off whenever the database's zone is not UTC).
    // `CURRENT_DATE` is fixed for a statement: the licence and its assignment get the same day.
    let server_insert = if full_columns {
        "INSERT INTO servers \
           (id, cluster_id, name, hostname, os, pinned_ip, platform_paused, ingest_mode, created_at) \
         SELECT $4::uuid, cluster_id, $5::text, $5::text, $9::text, '', FALSE, 'Active', NOW() \
         FROM claimed"
    } else {
        // a database from before those columns (see `is_undefined_column`)
        "INSERT INTO servers (id, cluster_id, name, created_at) \
         SELECT $4::uuid, cluster_id, $5::text, NOW() FROM claimed"
    };
    format!(
        "WITH claimed AS ( \
           DELETE FROM cluster_join_otps \
           WHERE cluster_id = (SELECT id FROM clusters WHERE id = $1 FOR KEY SHARE) \
             AND otp = $2 AND expires_at > $3 \
           RETURNING cluster_id \
         ), new_server AS ( \
           {server_insert} \
           RETURNING id \
         ), new_license AS ( \
           INSERT INTO licenses \
             (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id, \
              is_trial) \
           SELECT $7::uuid, $6::uuid, 'Total', CURRENT_DATE, 1, CURRENT_DATE + 30, $6::uuid, TRUE \
           FROM new_server \
           WHERE NOT EXISTS (SELECT 1 FROM licenses WHERE customer_id = $6::uuid AND is_trial) \
           ON CONFLICT DO NOTHING \
           RETURNING id \
         ), new_assignment AS ( \
           INSERT INTO server_license_assignments \
             (id, server_id, license_id, activates_at) \
           SELECT $8::uuid, new_server.id, new_license.id, CURRENT_DATE \
           FROM new_server, new_license \
           RETURNING id \
         ), spent_unified AS ( \
           DELETE FROM otps \
           WHERE otp_type = 'cluster_join' \
             AND subject_id IN (SELECT cluster_id FROM claimed) \
           RETURNING subject_id \
         ), audit AS ( \
           INSERT INTO audit_log \
             (id, cluster_id, actor_type, actor_id, action, resource_type, resource_id, metadata) \
           SELECT gen_random_uuid(), claimed.cluster_id, 'Agent', new_server.id, 'AgentEnroll', \
                  'Server', new_server.id, \
                  jsonb_build_object('serverId', new_server.id::text, \
                                     'clusterId', claimed.cluster_id::text) \
           FROM claimed, new_server \
           RETURNING id \
         ) \
         SELECT new_server.id AS server_id, \
                (SELECT id FROM new_license) AS license_id, \
                (SELECT id FROM new_assignment) AS assignment_id \
         FROM new_server"
    )
}

/// Spends the stored join code of the cluster and creates the server, its trial licence and the
/// licence's assignment, all or nothing (VEZHA-166); the trial only for the owner's first join
/// (VEZHA-164). `Ok(true)`: this call spent the code and the server exists (with its trial
/// licence and assignment when the owner had none before). `Ok(false)`: this call did not (the code was spent by a join that was
/// faster, replaced by a new one, or expired since the check): nothing was written. `Err`: a
/// statement error; nothing was written and the code is as it was, so a later join with it works.
///
/// An error whose cause is a lost connection leaves it unknown whether the statement ran (the
/// server may have committed it before the answer was lost): like every step after the code
/// check it is NOT run again (VEZHA-231), the caller gets the failure and the agent's own retry
/// finds either the server's code spent or still stored.
///
/// VEZHA-33 D3 (the S1 licence protocol, QA N9): the statement runs in a transaction that first takes
/// the OWNER's trial lock ([`JOIN_TRIAL_LOCK_SQL`]), so two joins of one owner on two pooled
/// connections (or two replicas) take the statement's snapshot one after the other: the second one's
/// `NOT EXISTS` sees the first one's trial and mints none, whether or not the partial unique index
/// `idx_licenses_one_trial_per_customer` exists (its start-up build can fail and only warns). The
/// statement itself, its cluster-first row lock order and its answers are unchanged; the lock is
/// taken before any row lock of it and nothing else takes it, so no cycle can form.
pub(super) async fn redeem_join_otp(
    db: &mut crate::PgConn,
    join: JoinRedeem<'_>,
) -> Result<bool, Status> {
    let license_id = Uuid::new_v4();
    let assignment_id = Uuid::new_v4();
    let mut tx = db.begin().await.map_err(db_status)?;
    let outcome = redeem_join_in(&mut tx, &join, license_id, assignment_id).await;
    let row = match outcome {
        Ok(row) => row,
        Err(err) => {
            // nothing of the statement is kept; a connection that is gone fails this too
            let _ = tx.rollback().await;
            return Err(db_status(err));
        }
    };
    tx.commit().await.map_err(db_status)?;
    if let Some(row) = &row {
        // the licence id comes back only when this join minted the owner's one trial
        if row.get::<_, Option<Uuid>>("license_id").is_some() {
            info!(server_id = %join.server_id, %license_id, "issued 30-day trial license");
        } else {
            info!(server_id = %join.server_id, "joined without a trial license (the owner's trial was minted before)");
        }
    }
    Ok(row.is_some())
}

/// The owner's trial lock (VEZHA-33 D3), transaction-scoped like the licence locks of `main.rs`
/// (`pg_advisory_xact_lock`: released by the commit or the rollback, never by a connection that goes
/// back to the pool); `$1` the owner (the customer of the trial). Its own family of names
/// (`vezha:license-trial:`), apart from the server's and the licence's.
const JOIN_TRIAL_LOCK_SQL: &str = "SELECT pg_advisory_xact_lock(\
     hashtextextended('vezha:license-trial:' || $1::uuid::text, 0))";

/// The steps of [`redeem_join_otp`] inside its transaction: the owner's lock, then the statement
/// (the one with the columns the schema script adds; on a database from before them, the one without
/// them, after the savepoint of the first one was rolled back: an error aborts a transaction).
async fn redeem_join_in(
    tx: &mut crate::pg_pool::Tx<'_>,
    join: &JoinRedeem<'_>,
    license_id: Uuid,
    assignment_id: Uuid,
) -> Result<Option<tokio_postgres::Row>, tokio_postgres::Error> {
    tx.execute(JOIN_TRIAL_LOCK_SQL, &[&join.owner_id]).await?;
    let attempt = {
        let savepoint = tx.savepoint("vezha_join_full").await?;
        let attempt = savepoint
            .query_opt(
                redeem_join_otp_sql(true).as_str(),
                &[
                    &join.cluster_id,
                    &join.otp,
                    &join.now,
                    &join.server_id,
                    &join.hostname,
                    &join.owner_id,
                    &license_id,
                    &assignment_id,
                    &join.os,
                ],
            )
            .await;
        match attempt {
            Ok(row) => {
                savepoint.commit().await?;
                Ok(row)
            }
            Err(err) => {
                // the server may have aborted the connection with it: the first error is the one
                let _ = savepoint.rollback().await;
                Err(err)
            }
        }
    };
    match attempt {
        Ok(row) => Ok(row),
        Err(err) if is_undefined_column(&err) => {
            tx.query_opt(
                redeem_join_otp_sql(false).as_str(),
                &[
                    &join.cluster_id,
                    &join.otp,
                    &join.now,
                    &join.server_id,
                    &join.hostname,
                    &join.owner_id,
                    &license_id,
                    &assignment_id,
                ],
            )
            .await
        }
        Err(err) => Err(err),
    }
}

/// The reconnect redemption (VEZHA-167): ONE statement that spends the stored code of the
/// server (the legacy row), deletes the unified `otps` row of the same code (`server_reconnect`
/// for this server; no other row is matched) and writes the one `AgentReconnect` row, read
/// FROM the server's own row (so none is written for a server that is gone). The actor is the
/// server (`actor_type = 'Agent'`, `actor_id` is NOT NULL); the metadata is the two ids and
/// never the code. No transaction: the pool's single connection is shared (VEZHA-166). A failing
/// statement leaves the codes as they were and the caller fails. `$1` the server.
///
/// The audit row has a foreign key to the cluster, so the statement needs the cluster's row; a
/// deletion of the cluster locks it first and cascades to the server and its codes. Both deletes
/// therefore lock the cluster's row (`FOR KEY SHARE`, an uncorrelated InitPlan evaluated before
/// the first row is touched) BEFORE the code's row, the order of the deletion, as the join's
/// claim does: with the opposite order the two waited for each other and Postgres ended the
/// cycle after 1 s by aborting one side (VEZHA-167 QA, `a_reconnect_that_meets_a_cluster_deletion...`).
///
/// The order of the two deletes among themselves matters too, and it is the REVERSE of the text:
/// the executor runs data-modifying steps that nothing reads in the opposite order of their
/// definition, so `spent_unified` takes the unified row before `consumed` takes the per-table
/// row, the order of `DELETE_SERVER_SQL` (the unified row first, the per-table row by cascade at
/// the end); a swap of the two would form a lock cycle with a server deletion (VEZHA-167 TL,
/// `a_reconnect_that_meets_a_server_deletion_forms_no_lock_cycle`).
const CONSUME_RECONNECT_OTP_SQL: &str = "\
WITH consumed AS ( \
  DELETE FROM server_reconnect_otps WHERE server_id = $1 \
    AND (SELECT id FROM clusters \
         WHERE id = (SELECT cluster_id FROM servers WHERE id = $1) FOR KEY SHARE) IS NOT NULL \
  RETURNING server_id \
), spent_unified AS ( \
  DELETE FROM otps WHERE otp_type = 'server_reconnect' AND subject_id = $1 \
    AND (SELECT id FROM clusters \
         WHERE id = (SELECT cluster_id FROM servers WHERE id = $1) FOR KEY SHARE) IS NOT NULL \
  RETURNING subject_id \
), audit AS ( \
  INSERT INTO audit_log \
    (id, cluster_id, actor_type, actor_id, action, resource_type, resource_id, metadata) \
  SELECT gen_random_uuid(), s.cluster_id, 'Agent', s.id, 'AgentReconnect', 'Server', s.id, \
         jsonb_build_object('serverId', s.id::text, 'clusterId', s.cluster_id::text) \
  FROM servers s WHERE s.id = $1 \
  RETURNING id \
) \
SELECT count(*)::bigint AS written FROM audit";

pub(super) async fn consume_reconnect_otp(client: &Client, server_id: Uuid) -> Result<(), Status> {
    client
        .query_one(CONSUME_RECONNECT_OTP_SQL, &[&server_id])
        .await
        .map_err(db_status)?;
    Ok(())
}

pub(super) async fn ensure_server_exists(client: &Client, server_id: Uuid) -> Result<(), Status> {
    if !server_exists(client, server_id).await? {
        return Err(fixed(Code::NotFound, "[0x000C000B] Server not found"));
    }
    Ok(())
}

async fn server_exists(client: &Client, server_id: Uuid) -> Result<bool, Status> {
    let row = client
        .query_opt("SELECT 1 FROM servers WHERE id = $1", &[&server_id])
        .await
        .map_err(db_status)?;
    Ok(row.is_some())
}

/// TASK-039-A residual — verify the Hello's HMAC against the
/// server's stored identity secret.
///
///   * No such server → refused (cause `UnknownServer`), after the SAME single query and the
///     SAME proof computation as a server that exists (VEZHA-176, see [`check_identity_proof`]).
///   * Server without a secret that HAS been seen (`last_seen_at` is set: it connected before, so
///     it is a legacy server in service) → [`HelloIdentity::Legacy`], accepted (transitional; no
///     proof is looked at).
///   * Server without a secret that was NEVER seen (`last_seen_at IS NULL`: enrolled, but MintCert
///     never completed, or a legacy row that never connected) → refused (cause
///     `NoSecretNeverSeen`), after the same single query and the same proof computation as an
///     unknown server, so the answer and its work are those of any other refusal (VEZHA-158).
///     Nothing sets `last_seen_at` before the first hello (the hello itself, after this check,
///     and the presence refresh of a stream that already passed it, are the only writers).
///   * Secret stored, no HMAC fields on the Hello → refused.
///   * Secret stored, HMAC mismatches → refused.
///   * Secret stored, timestamp outside ±120 s of now → refused.
///   * All present and matching → [`HelloIdentity::Proven`] (the one case whose nonce is
///     remembered by the caller, VEZHA-159: a proof is good once).
///
/// The caller answers every refusal with [`identity_refusal`], whatever the cause: the cause is
/// for the server log only.
///
/// Bubbles `Err(Status)` only on DB-access failures.
pub(crate) async fn verify_hello_identity(
    db: &Client,
    server_id: Uuid,
    hello: &grpc::Hello,
    legacy: LegacyHelloPolicy,
) -> Result<HelloIdentity, Status> {
    let row = db
        .query_opt(
            "SELECT identity_secret, last_seen_at IS NOT NULL AS seen, \
                    CASE WHEN pending_identity_expires_at > now() \
                         THEN pending_identity_secret END AS pending_secret \
             FROM servers WHERE id = $1",
            &[&server_id],
        )
        .await
        .map_err(db_status)?;
    // VEZHA-181: the live (unexpired) pending secret of a renewal, if there is one
    let pending: Option<Vec<u8>> = row
        .as_ref()
        .and_then(|row| row.get::<_, Option<Vec<u8>>>("pending_secret"));
    let mut never_seen_without_secret = false;
    let mut legacy_refused = false;
    let (key, known): (Vec<u8>, bool) = match row {
        // no such server: the proof is checked against a fixed key, so that this branch does the
        // work of the others (a proof that fails whatever it says)
        None => (UNKNOWN_SERVER_PROOF_KEY.to_vec(), false),
        Some(row) => match row.get::<_, Option<Vec<u8>>>("identity_secret") {
            Some(secret) => (secret, true),
            None if row.get::<_, bool>("seen") => match legacy {
                LegacyHelloPolicy::Admit => {
                    // Legacy path: no secret, but the server has connected before (a legacy
                    // server in service). Admitted while `LEGACY_HELLO_POLICY=admit` (the
                    // default): counted and logged (rate limited) so the owner can see the
                    // usage before flipping the policy to `refuse` (VEZHA-22, finding A).
                    note_legacy_hello_admitted(server_id);
                    return Ok(HelloIdentity::Legacy);
                }
                LegacyHelloPolicy::Refuse => {
                    // `LEGACY_HELLO_POLICY=refuse`: a hello that would be admitted on the id
                    // alone is checked like an unknown server (the fixed key, the same work, the
                    // same uniform answer); only the cause in the log tells it apart.
                    legacy_refused = true;
                    (UNKNOWN_SERVER_PROOF_KEY.to_vec(), false)
                }
            },
            None => {
                // VEZHA-158: no secret and never seen, so there is nothing a bare id may open:
                // checked like an unknown server (the fixed key, the same work, the same answer);
                // only the cause in the log tells it apart.
                never_seen_without_secret = true;
                (UNKNOWN_SERVER_PROOF_KEY.to_vec(), false)
            }
        },
    };
    // VEZHA-159 TL: the proof's MAC runs over the session id and the nonce BEFORE anything is
    // verified, and both are the peer's strings (up to the 4 MiB message limit: ~166 ms of HMAC
    // in a debug build, per unauthenticated hello). A real agent sends a UUID, 32 hex characters
    // and 64 hex characters, so a field over the cap is not one: refused like every other
    // unproven hello, whether or not the id is a server (the cap does not depend on `known`).
    if identity_fields_too_long(hello) {
        return Ok(HelloIdentity::Refused(IdentityCause::FieldTooLong));
    }
    // VEZHA-178: a proof whose purpose slot is one of the labels of the enrolment calls was made
    // for MintCert / AcknowledgeIdentityRotation, never for a stream: refused like a wrong proof
    // (after the same work, so that nothing tells the answer apart).
    let reserved = identity_rotation::is_reserved_purpose(&hello.session_id);
    let now = datetime::unix_now();
    match check_identity_proof(&key, known, server_id, hello, now) {
        Ok(()) if reserved => Ok(HelloIdentity::Refused(IdentityCause::ProofMismatch)),
        Ok(()) => Ok(HelloIdentity::Proven),
        Err(IdentityCause::UnknownServer) if never_seen_without_secret => {
            Ok(HelloIdentity::Refused(IdentityCause::NoSecretNeverSeen))
        }
        Err(IdentityCause::UnknownServer) if legacy_refused => {
            Ok(HelloIdentity::Refused(IdentityCause::LegacyRefused))
        }
        Err(cause) => {
            // VEZHA-181: not the current secret; the pending one of a renewal that the agent has
            // not acknowledged is tried next (the first proof with it promotes it). Only a server
            // that has a live pending secret does this second computation.
            match pending {
                Some(pending)
                    if known
                        && check_identity_proof(&pending, true, server_id, hello, now).is_ok()
                        && !reserved =>
                {
                    Ok(HelloIdentity::ProvenPending(pending))
                }
                _ => Ok(HelloIdentity::Refused(cause)),
            }
        }
    }
}

/// Logs the real cause of a refused hello, with the server id and nothing the peer chose.
///
/// A hello for an id that is NOT a server is the one refusal an unauthenticated peer can repeat
/// without knowing anything (a stranger needs no id, no secret, no certificate), and it is a line
/// this ticket added: the refusals of a real server keep one line each, as before, because the
/// operator reads from them which agent has the wrong secret or clock. So the line of an unknown
/// id is bounded like the other warnings an outsider can provoke (the [`crate::log_gate::LogGate`] of
/// VEZHA-213, as in [`owner_gate`]): one line per window for the whole process, counting what it
/// held back.
pub(super) fn log_identity_refusal(
    unknown_server_throttle: &crate::log_gate::LogGate,
    now: std::time::Instant,
    window: StdDuration,
    server_id: Uuid,
    cause: IdentityCause,
) {
    // a hello for an id that is not a server, or for a server that never finished its enrolment
    // (VEZHA-158), is repeatable by a peer that knows nothing but an id: both are bounded
    let held_back = if matches!(
        cause,
        IdentityCause::UnknownServer
            | IdentityCause::NoSecretNeverSeen
            | IdentityCause::LegacyRefused
    ) {
        match unknown_server_throttle.admit(now, window) {
            Some(held_back) => held_back,
            None => return,
        }
    } else {
        0
    };
    warn!(
        %server_id,
        cause = cause.as_log(),
        similar_refusals_held_back = held_back,
        "rejecting Hello: identity not proven"
    );
}

/// What the ingress does with a hello of a server that has NO identity secret but HAS been seen
/// (`LEGACY_HELLO_POLICY`, VEZHA-22 finding A; the "slice B" of VEZHA-158).
///
/// * `Admit` (the default): the hello is admitted on the server id alone, as before; each such
///   admission is counted (`LEGACY_HELLO_ADMITTED`) and logged, rate limited, so the owner can
///   read how many legacy agents are still in service before flipping the policy.
/// * `Refuse`: the same hello is refused with the uniform refusal of every other identity failure
///   (the agent must be re-enrolled with a reconnect code, which mints its secret). The
///   enrolment path (join and reconnect codes, MintCert) is not a Hello and is unaffected.
///
/// Cutover order (owner, TESTING.md "VEZHA-22 fix batch"): issue the reconnect codes for every
/// server the count query lists first, wait for them to be redeemed, then set `refuse`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub(crate) enum LegacyHelloPolicy {
    #[default]
    Admit,
    Refuse,
}

impl LegacyHelloPolicy {
    /// `admit` or `refuse` (any case, blanks ignored); unset or blank is `admit`. Anything else
    /// is an error that stops the start-up: a typo must not silently keep the weak policy
    /// (the one case is `refuse`, which is why it is never guessed from a near miss).
    pub(crate) fn parse(raw: Option<&str>) -> Result<Self, String> {
        let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
            return Ok(Self::Admit);
        };
        match raw.to_ascii_lowercase().as_str() {
            "admit" => Ok(Self::Admit),
            "refuse" => Ok(Self::Refuse),
            _ => Err(format!(
                "LEGACY_HELLO_POLICY must be `admit` or `refuse`, got {raw:?}"
            )),
        }
    }

    /// The policy of the process environment (read once per hello: a handful per second at most).
    /// An unreadable value falls back to the DEFAULT with a warning: the ingress must not refuse
    /// every agent because of a typo; the start-up check of `main` already stops the process.
    pub(crate) fn from_env() -> Self {
        match Self::parse(std::env::var("LEGACY_HELLO_POLICY").ok().as_deref()) {
            Ok(policy) => policy,
            Err(message) => {
                warn!("{message}; using `admit`");
                Self::Admit
            }
        }
    }
}

/// Legacy hellos admitted by this process since it started (VEZHA-22, `LEGACY_HELLO_POLICY=admit`).
/// Process-wide, so NO test reads it (other tests of the process add to it): a test counts on its
/// own `LEGACY_HELLO_TEST_COUNTER`.
static LEGACY_HELLO_ADMITTED: AtomicU64 = AtomicU64::new(0);

/// One line per window for the whole process, with the number held back.
static LEGACY_HELLO_ADMITTED_WARN: crate::log_gate::LogGate = crate::log_gate::LogGate::new();
#[cfg(not(test))]
const LEGACY_HELLO_ADMITTED_WARN_WINDOW: StdDuration = StdDuration::from_secs(300);
#[cfg(test)]
const LEGACY_HELLO_ADMITTED_WARN_WINDOW: StdDuration = StdDuration::ZERO;

#[cfg(test)]
tokio::task_local! {
    /// A counter of the TEST that scoped it: the admissions of the hellos verified inside
    /// `LEGACY_HELLO_TEST_COUNTER.scope(..)` are counted here too. The process-wide counter above is
    /// shared by every test of the process (VEZHA-22 TL notes finding 5), so a test asserts on its
    /// own counter, never on that one.
    pub(crate) static LEGACY_HELLO_TEST_COUNTER: Arc<AtomicU64>;
}

/// Counts one legacy admission and logs it (rate limited; the server id only, no secret and
/// nothing the peer chose).
pub(super) fn note_legacy_hello_admitted(server_id: Uuid) {
    #[cfg(test)]
    let _ = LEGACY_HELLO_TEST_COUNTER.try_with(|counter| counter.fetch_add(1, Ordering::Relaxed));
    let total = LEGACY_HELLO_ADMITTED.fetch_add(1, Ordering::Relaxed) + 1;
    if let Some(held_back) = LEGACY_HELLO_ADMITTED_WARN
        .admit(std::time::Instant::now(), LEGACY_HELLO_ADMITTED_WARN_WINDOW)
    {
        warn!(
            %server_id,
            legacy_hello_admitted = total,
            similar_admissions_held_back = held_back,
            "admitting a legacy Hello: the server has no identity secret, so its id alone is its identity (LEGACY_HELLO_POLICY=admit); re-enrol it with a reconnect code and then set LEGACY_HELLO_POLICY=refuse"
        );
    }
}

/// Bounds the log line of a hello for an id that is not a server: one per window, for the whole
/// process.
pub(super) static UNKNOWN_SERVER_HELLO_WARN: crate::log_gate::LogGate =
    crate::log_gate::LogGate::new();
#[cfg(not(test))]
pub(super) const UNKNOWN_SERVER_HELLO_WARN_WINDOW: StdDuration = StdDuration::from_secs(60);
/// No window in a test process: the tests of the suites share one process and one log, and the
/// ones that read the line of their own hello must not depend on which test spoke first. The
/// throttle itself is tested through [`log_identity_refusal`] with its own throttle and window.
#[cfg(test)]
pub(super) const UNKNOWN_SERVER_HELLO_WARN_WINDOW: StdDuration = StdDuration::ZERO;

/// The key the proof of a hello for an id that is not a server is computed against (VEZHA-176).
/// Fixed, not secret: it only has to make that branch spend the time of the others.
pub(crate) const UNKNOWN_SERVER_PROOF_KEY: [u8; 32] = *b"vezha-unknown-server-proof-key-1";

/// The window of the proof's timestamp around the server's clock, in seconds. Agent and backend
/// should be NTP-synced; 2 minutes is generous for clock skew without giving attackers a useful
/// window for capture-and-replay: the nonce of a proof that verified is remembered for this window
/// plus a margin (VEZHA-159, `nonce_cache`), so a hello replayed inside the window is refused with
/// the answer of a wrong proof (pinned by `handshake_identity_matrix`). The memory is per process
/// unless Redis is configured.
const IDENTITY_PROOF_WINDOW_SECS: u64 = 120;

/// The longest session id, nonce or proof (in bytes) a hello may carry for its identity proof to
/// be looked at at all (VEZHA-159 TL). The agent sends a UUID (36), 32 hex characters (the 16
/// random bytes of the nonce) and 64 hex characters (the HMAC-SHA256); this is eight times the
/// longest of them. The reason it exists: the MAC is computed over these strings before the proof
/// is verified, and they may be megabytes.
pub(crate) const IDENTITY_FIELD_MAX_BYTES: usize = 256;

pub(super) fn identity_fields_too_long(hello: &grpc::Hello) -> bool {
    hello.session_id.len() > IDENTITY_FIELD_MAX_BYTES
        || hello.identity_nonce_hex.len() > IDENTITY_FIELD_MAX_BYTES
        || hello.identity_hmac_hex.len() > IDENTITY_FIELD_MAX_BYTES
}

/// What the identity check of a hello came to.
pub(crate) enum HelloIdentity {
    /// The server has a secret and the hello proved it.
    Proven,
    /// VEZHA-181: the hello proved the PENDING secret of an unacknowledged renewal (the secret is
    /// carried so that the promotion is compare-and-set on it). The caller promotes it.
    ProvenPending(Vec<u8>),
    /// The server has no secret (a legacy agent): admitted without a proof.
    Legacy,
    /// Not proven; the cause is for the log, never for the peer.
    Refused(IdentityCause),
}

/// Why a hello did not prove an identity. NEVER put on the wire: [`identity_refusal`] is the one
/// answer for all of them (VEZHA-176).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IdentityCause {
    /// The proof verified, but its nonce was already used inside the window (VEZHA-159).
    Replayed,
    /// The session id, the nonce or the proof is longer than [`IDENTITY_FIELD_MAX_BYTES`].
    FieldTooLong,
    UnknownServer,
    /// The server exists but has no identity secret and was never seen (VEZHA-158): it did not
    /// finish its enrolment (no MintCert), so a bare id is no identity. Answered as an unknown
    /// server; the cause only tells the operator's log apart.
    NoSecretNeverSeen,
    /// The server has no identity secret but HAS been seen (a legacy agent in service) and
    /// `LEGACY_HELLO_POLICY=refuse`: a bare id is no identity any more (VEZHA-22, finding A).
    /// Answered as an unknown server, like every other refusal.
    LegacyRefused,
    ProofMissing,
    TimestampOutsideWindow,
    ProofNotHex,
    /// The session id has a `|` or the nonce is not exactly 32 lowercase hex characters
    /// (VEZHA-178 TL F4), whatever the MAC says.
    ProofMalformed,
    ProofMismatch,
    /// `CLIENT_CERT_MODE=enforce` and the forwarded client certificate did not verify (VEZHA-177).
    /// Answered as every other identity failure.
    ClientCertRefused,
}

impl IdentityCause {
    /// A fixed word for the server log (no value of the peer).
    pub(super) fn as_log(self) -> &'static str {
        match self {
            Self::Replayed => "nonce already used (replay)",
            Self::FieldTooLong => "session id, nonce or proof too long",
            Self::UnknownServer => "unknown server",
            Self::NoSecretNeverSeen => {
                "no identity secret and never seen (enrolment not completed)"
            }
            Self::LegacyRefused => {
                "no identity secret (legacy agent) and LEGACY_HELLO_POLICY=refuse: reconnect with a new code"
            }
            Self::ProofMissing => "proof fields missing",
            Self::TimestampOutsideWindow => "timestamp outside the window",
            Self::ProofNotHex => "proof is not hex",
            Self::ProofMalformed => {
                "session id has a separator or the nonce is not 32 hex characters"
            }
            Self::ProofMismatch => "proof does not match",
            Self::ClientCertRefused => {
                "forwarded client certificate not verified and CLIENT_CERT_MODE=enforce"
            }
        }
    }
}

/// The proof check of a hello against `key`, with NO early exit: the timestamp, the encoding of the
/// proof and the HMAC are all computed whatever the first of them says, and the comparison is
/// `constant_time_eq`. A server that does not exist is checked against a fixed dummy key
/// (`known == false`) and fails after the same work as a wrong proof, so the time of the answer
/// does not tell the cases apart (VEZHA-176; no sleeps). The cause reported is the first that
/// applies, in the order of the checks: unknown, missing fields, timestamp, encoding, mismatch.
pub(super) fn check_identity_proof(
    key: &[u8],
    known: bool,
    server_id: Uuid,
    hello: &grpc::Hello,
    now_unix: i64,
) -> Result<(), IdentityCause> {
    check_proof_kind(ProofKind::Hello, key, known, server_id, hello, now_unix)
}

/// Which call a proof was made for. The payload of the two differs in its FIRST field (VEZHA-178
/// TL F4), so a proof made for one is no proof for the other whatever its other fields say: no
/// Hello can ever form the payload of a renewal or an acknowledgement, and the other way round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProofKind {
    /// The agent's Hello: `identity_v1|{server_id}|{session_id}|{nonce}|{timestamp}`.
    Hello,
    /// The enrolment calls of a rotation (`MintCert` renewal, `AcknowledgeIdentityRotation`):
    /// `identity_mint_v1|{server_id}|{purpose}|{nonce}|{timestamp}`.
    Enrolment,
}

impl ProofKind {
    pub(crate) const fn prefix(self) -> &'static str {
        match self {
            Self::Hello => "identity_v1",
            Self::Enrolment => "identity_mint_v1",
        }
    }
}

/// Whether the text of a proof's `session_id` slot and its nonce have the shape that makes the
/// payload unambiguous and the nonce one value (VEZHA-178 TL F4): no `|` in the session id (the
/// payload's separator: `a|b` + nonce `c` and `a` + nonce `b|c` would be one payload), and a nonce
/// of exactly 32 LOWERCASE hex characters (what the agent sends: 16 random bytes as `{b:02x}`).
/// The nonce is the replay memory's key, so `AB..` and `ab..` must not be two nonces.
fn identity_proof_shape_ok(hello: &grpc::Hello) -> bool {
    let nonce = hello.identity_nonce_hex.as_bytes();
    !hello.session_id.contains('|')
        && nonce.len() == 32
        && nonce
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}

/// [`check_identity_proof`] for a kind of call (see [`ProofKind`]); the work is the same for both.
pub(super) fn check_proof_kind(
    kind: ProofKind,
    key: &[u8],
    known: bool,
    server_id: Uuid,
    hello: &grpc::Hello,
    now_unix: i64,
) -> Result<(), IdentityCause> {
    let fields_present = !hello.identity_hmac_hex.is_empty()
        && !hello.identity_nonce_hex.is_empty()
        && hello.identity_timestamp != 0;
    let in_window = now_unix.abs_diff(hello.identity_timestamp) <= IDENTITY_PROOF_WINDOW_SECS;
    let shape_ok = identity_proof_shape_ok(hello);

    let payload = format!(
        "{}|{server_id}|{}|{}|{}",
        kind.prefix(),
        hello.session_id,
        hello.identity_nonce_hex,
        hello.identity_timestamp,
    );
    let expected = identity_mac(key, payload.as_bytes());
    let provided = hex::decode(&hello.identity_hmac_hex);
    // the comparison is made on EVERY branch (an empty slice stands in for a proof that is not
    // hex, for a key the HMAC refused), and its result is combined with `&`, not `&&`: nothing
    // short-circuits it away (the structural guard of `hello_refusal_tests` counts the calls)
    let equal = identity_compare(
        expected.as_deref().unwrap_or_default(),
        provided.as_deref().unwrap_or_default(),
    );
    let matches = equal & expected.is_some() & provided.is_ok();

    if !known {
        Err(IdentityCause::UnknownServer)
    } else if !fields_present {
        Err(IdentityCause::ProofMissing)
    } else if !in_window {
        Err(IdentityCause::TimestampOutsideWindow)
    } else if provided.is_err() {
        Err(IdentityCause::ProofNotHex)
    } else if !shape_ok {
        Err(IdentityCause::ProofMalformed)
    } else if !matches {
        Err(IdentityCause::ProofMismatch)
    } else {
        Ok(())
    }
}

/// The HMAC of the proof's payload under `key` (None only for a key the HMAC refuses, which
/// HMAC-SHA256 does not do for any length). The ONE place the proof's MAC is computed: every
/// branch of [`check_identity_proof`] calls it exactly once.
fn identity_mac(key: &[u8], payload: &[u8]) -> Option<Vec<u8>> {
    #[cfg(test)]
    proof_work::record_mac(key);
    use hmac::{Hmac, Mac};
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key).ok()?;
    mac.update(payload);
    Some(mac.finalize().into_bytes().to_vec())
}

/// The ONE comparison of a computed proof with the one the peer sent (constant time in the
/// content); every branch of [`check_identity_proof`] calls it exactly once.
fn identity_compare(expected: &[u8], provided: &[u8]) -> bool {
    #[cfg(test)]
    proof_work::record_compare();
    crate::constant_time_eq(expected, provided)
}

/// The ONE answer to a hello whose identity was not proven (VEZHA-176): an unknown server id, a
/// server with a secret and a missing, stale, future, malformed or wrong proof. Same reason, same
/// text, byte for byte, so that an unauthenticated peer learns nothing about which server ids
/// exist or what part of the proof was wrong; the cause is in the server log with the server id.
///
/// The reason is `INVALID_CERT`, the one of the four existing reasons that does not say "no such
/// server" (`SERVER_NOT_FOUND`, what every refusal used to say, told the peer exactly that) and
/// that is true of every case: the hello's proof is what failed. The real agent does not branch on
/// the reason (`agent/src/grpc/stream.rs` logs `{reason:?} - {message}` and retries), so what
/// makes the answer actionable for an agent whose secret is stale is the TEXT: it names the
/// server id, the identity secret and the clock, and the way out (re-enrol).
pub(super) fn identity_refusal() -> grpc::Welcome {
    rejected_welcome_with(grpc::RejectionReason::InvalidCert, IDENTITY_REFUSAL_TEXT)
}

/// The text of [`identity_refusal`]. A server-side code (`0x000C0016`) ties the line the agent
/// logs to the operator's side.
pub(super) const IDENTITY_REFUSAL_TEXT: &str = "[0x000C0016] identity verification failed (check the server id, the identity secret and the clock, or re-enrol the agent)";

#[cfg(test)]
mod qa_g1c_target_tests;
