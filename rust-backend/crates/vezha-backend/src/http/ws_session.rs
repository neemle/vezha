use crate::*;
use vezha_domain::access::cluster_role_rank;

/// TASK-039-E, VEZHA-139 — the periodic re-check of a long-lived session: a WebSocket
/// (`run_ws_with_session_watchdog`) or the live-telemetry SSE stream (`stream_live_telemetry`).
/// Without it a session is authorised once, at its upgrade, and a user blocked, deleted,
/// removed from the cluster or demoted mid-session keeps it until they close the tab.
///
/// The watchdog ticks every `WS_REAUTH_INTERVAL` (60 s). A revocation takes effect up to 60 s
/// later while the database answers; during a database outage, at the next tick that can read the
/// status (VEZHA-214; see the unanswered-tick limit below). It asks our own database, in this
/// order:
///
/// 1. the account status of the captured user id (`read_account_standing`, the statement of
///    `reject_if_blocked_or_deleted`, which also returns the STORED platform-admin flag of the
///    row; VEZHA-35 PG2c-3: through the access port, ONE checkout of the directory pool, like
///    every read of the gate below it, so a tick of a remote-control session makes eight checkouts
///    one after the other: the account, the cluster of the server, the owner and the member row
///    twice (the Admin gate asks the membership and the role), the pause and the licence): a 403
///    (blocked, deleted) ends the session;
/// 2. only when that passed, the SAME gate the route used at its upgrade
///    (`SessionRecheck`): the Admin gate `verify_server_admin_access` for the three remote
///    control tunnels (terminal, VNC, docker exec), the membership gate
///    `verify_server_access` for the SSE stream. A removal from the cluster, a demotion below
///    Admin (tunnels only), the deletion of the server and a server that moved to a cluster the
///    caller cannot reach all answer 403 or 404 and end the session. Grant holders are decided
///    as at the upgrade; so is a platform admin, for as long as the stored flag is still true
///    (see below).
///
/// The platform-admin flag (VEZHA-219). A session whose `AuthContext` was captured with
/// `is_admin` (the claim of the token at the upgrade) is held by the platform flag, wholly or
/// in part: the dashboard socket (`SessionRecheck::PlatformAdmin`) entirely, a tunnel or SSE
/// stream of a server of a cluster the user is not in (the gates let `is_admin` through). The
/// tick reads the stored `app_users.is_admin` in the same statement as the status; once it is
/// no longer true, the dashboard ends, and a tunnel or stream is asked its gate AGAIN as a
/// non-admin (`current_authority`): a user who is also a member or the Owner of the cluster
/// keeps the access that membership gives (an Owner passes the Admin gate, a Viewer does not),
/// anyone else is refused and the session ends. A session captured without the flag never
/// reads it: a cluster role is not the platform's to withdraw. The BOUND, stated plainly: the
/// stored flag is written by `update_user_role` (the demotion route, at once) and by
/// `ensure_oidc_user_db` when THAT user makes a request with a
/// token whose admin verdict is a decision (VEZHA-213: `Unknown` writes nothing; VEZHA-219:
/// neither does `NoClaim`, a token with no `realm_access.roles`, so a narrower-scope client of
/// the same user cannot demote them), so a platform
/// admin whose role is withdrawn only in the identity provider keeps the session until they
/// (or the route) next write the flag; and the identity provider is still the authority of
/// that flag: a user demoted by the route whose token still carries the role is promoted again
/// by their next request.
///
/// What does NOT end a session (VEZHA-96, VEZHA-139, VEZHA-218): a tick that cannot get an
/// answer. The status check answers 503 `0x00010028`; a failed lookup in the gate is a 500 or the pool's 503 (see
/// `has_cluster_membership`); a tick that gets no answer at all within `SESSION_TICK_TIMEOUT`
/// (a database that drops packets instead of refusing: the socket stays open and a statement
/// waits for the operating system, minutes) is given up on and counts the same. All keep the
/// session and ask again at the next tick. The number of such ticks IN A ROW is bounded for
/// NON-administrators (VEZHA-214, `UnansweredTicks`, `SESSION_UNANSWERED_TICK_LIMIT`, 5 by
/// default): at the limit the session ends with a log line; an answered tick resets the count.
/// Administrators are exempt (`SessionRecheck::holds_admin_authority`: their tunnels are the
/// repair terminals of the very outage), decided from what the session already holds, never from
/// a query. So the revocation latency is up to 60 s while the database answers; during a database
/// outage a non-administrator's session is kept for at most the limit's worth of ticks and an
/// administrator's until the next tick that can read the status. This is a conservative default of an OWNER
/// decision (the limit, and whether 0 = no bound is wanted, are the owner's to change by the
/// variable). Only a 403 / 404 closes otherwise.
///
/// It deliberately does NOT round-trip Keycloak's userinfo endpoint with the streaming-token
/// snapshot from upgrade time, and it does NOT enforce the access token's expiry (OWNER
/// decision, pinned by `a_session_is_not_ended_by_its_tokens_expiry`): the access cookie has a
/// 5-min TTL but sessions routinely run for hours, and the SPA's silent refresh rotates the cookie
/// without updating the snapshot, so the snapshot was guaranteed to fail within a few minutes,
/// killing terminals / VNC / docker exec for no security benefit. The cost: whatever lives only in
/// the identity provider (the platform-admin claim of `AuthContext::is_admin`) is read at the
/// upgrade and not again: the tick sees it only through the stored flag (above); everything that
/// lives in OUR database (status, the stored flag, cluster membership, cluster role, grants, the
/// server's cluster) is re-read each tick.
///
/// Since the VEZHA-22 fix batch two more things bound a session, neither of which reads the token:
///
/// * the identity provider is asked, once per user per tick, whether the ACCOUNT is still
///   enabled (`idp_standing`, the admin client the backend already has): a user disabled or
///   deleted only at Keycloak loses every open session within one interval. It fails OPEN: an
///   unreachable or confused identity provider keeps the session (logged, rate limited);
/// * a remote-control session (terminal, VNC, docker exec) has a MAXIMUM AGE,
///   `WS_MAX_SESSION_SECS` (default 28800 = 8 h, 0 = off), checked by the watchdog itself.
///
/// Cost of one tick per open session, all primary-key or two-column lookups: 1 (status), plus
/// the gate. A remote-control tunnel (terminal, VNC, docker exec) pays the licence gate of its
/// upgrade on top (VEZHA-146, `require_remote_session_allowed`: the paused flag and the
/// effective licence, two more statements on one connection; counts below are without it).
/// Platform admin: 1 (the server's cluster) = 2 queries. Cluster Owner: 1 + 1 +
/// 1 (owner) + 1 (role: owner) = 4. Admin member: 1 + 1 + 2 (owner, member-or-grant) + 2
/// (owner, member) = 6. Grant holder: 1 + 1 + 2 + 3 = 7. SSE (membership only): 1 + 1 + the
/// membership part (platform admin 2, Owner 3, member 4). An SSE stream that shows full process
/// command lines (VEZHA-215: Owner, Admin, platform admin, grant holder) pays the role ladder
/// as well, the same count as the Admin gate above, until its caller stops passing it; a
/// Viewer's or Manager's stream (redacted from the start) stays at the membership cost.
pub(crate) const WS_REAUTH_INTERVAL: StdDuration = StdDuration::from_secs(60);

/// What the session watchdog asks again at every tick, besides the account status.
#[derive(Clone)]
pub(crate) enum SessionRecheck {
    /// The platform-admin dashboard socket: its only gate is the platform-admin flag, so it
    /// ends as soon as the STORED flag of the user is not true any more (VEZHA-219).
    PlatformAdmin,
    /// The terminal, VNC and docker exec tunnels: the Admin gate of their upgrade AND the gate
    /// of the server (paused flag, licence; VEZHA-146, `require_remote_session_allowed`).
    RemoteControl { server_id: Uuid, auth: AuthContext },
    /// The historical-metrics stream: the Admin gate of its start and nothing else (that route
    /// never asked the server's paused / licence gate, so its tick does not either).
    AdminHistory { server_id: Uuid, auth: AuthContext },
    /// The live-telemetry stream: the membership gate of its upgrade. The role never ends the
    /// stream: a demotion that leaves the user a member does not close it. It does matter for
    /// the full process command lines (VEZHA-215): while `full_command_lines` is `Some(flag)`
    /// and the flag is set, the tick also asks the role ladder of the stream's upgrade
    /// (`FULL_COMMAND_LINE_MIN_ROLE`) and clears the flag when the caller no longer passes it,
    /// so the stream goes on with redacted command lines from its next event. The flag is only
    /// ever cleared here (a promotion shows at the next stream), a tick that cannot answer
    /// leaves it as it is (like every other tick, a failed lookup keeps the session as it was),
    /// and a stream that started redacted asks nothing more than the membership.
    ServerAccess {
        server_id: Uuid,
        auth: AuthContext,
        full_command_lines: Option<Arc<AtomicBool>>,
    },
}

impl SessionRecheck {
    /// Does this session hold the authority of an administrator (VEZHA-214)? Such a session is
    /// never ended by the count of unanswered ticks (`UnansweredTicks`): during an outage it is
    /// what an operator repairs the platform with. Decided from what the session already holds,
    /// never from a query (an outage is exactly when a query fails):
    ///
    /// * the platform-admin dashboard socket: a platform admin by definition;
    /// * the terminal, VNC and docker-exec tunnels, and the history stream that uses their gate:
    ///   their upgrade passed the Admin gate, which only a platform admin, a cluster Owner, an
    ///   Admin member or a grant holder (counted as Owner) passes;
    /// * the live-telemetry stream: a platform admin (`auth.is_admin`, from the upgrade), or a
    ///   stream that shows full command lines, which is the same ladder (Owner, Admin, platform
    ///   admin, grant holder, VEZHA-215) and is re-read here at every tick, so a stream that
    ///   dropped to redacted lines after a demotion is an ordinary session from then on. A
    ///   Manager's or a Viewer's stream is not an administrator's.
    ///
    /// The limits of that data: it is the authority of the UPGRADE (or the last tick that could
    /// ask): a user demoted while the database is unreachable is still exempt until a tick can
    /// ask, which then applies the demotion as ever. `admin_withdrawn` is what an answered tick
    /// last found about the platform flag the session was captured with
    /// (`UnansweredTicks::admin_withdrawn`, VEZHA-214 QA): a stream that stays open only because
    /// its caller is a member (a Viewer or Manager who was a platform admin at the upgrade and no
    /// longer is) must not keep the exemption of its upgrade through every later outage. The
    /// tunnels need no such input (the Admin gate at the tick ended them), and a stream with full
    /// command lines keeps the cluster's own Admin authority, which the tick re-reads.
    pub(crate) fn holds_admin_authority(&self, admin_withdrawn: bool) -> bool {
        match self {
            SessionRecheck::PlatformAdmin
            | SessionRecheck::RemoteControl { .. }
            | SessionRecheck::AdminHistory { .. } => true,
            SessionRecheck::ServerAccess {
                auth,
                full_command_lines,
                ..
            } => {
                (auth.is_admin && !admin_withdrawn)
                    || full_command_lines
                        .as_ref()
                        .is_some_and(|flag| flag.load(AtomicOrdering::SeqCst))
            }
        }
    }
}

/// What one tick of the watchdog decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SessionVerdict {
    Keep,
    End,
}

/// A gate answer that is a REFUSAL of the user's access (403: not a member, role too low;
/// 404: the server is gone). Anything else (500 database error, 503) is a failure to ask.
pub(crate) fn is_access_refusal(err: &ApiError) -> bool {
    err.status == StatusCode::FORBIDDEN || err.status == StatusCode::NOT_FOUND
}

/// The longest one tick may take, connection acquisition and every query of it together
/// (VEZHA-218). A tick that is not answered in this time is given up on, keeps the session and
/// asks again at the next one (see `WS_REAUTH_INTERVAL`). Shorter than the interval, so a stuck
/// tick never overlaps the next, and far longer than the primary-key lookups a tick makes on a
/// healthy database (milliseconds) or the reconnect it may have to make first (bounded by
/// `POSTGRES_CONNECT_TIMEOUT`, which is the same 10 s: a reconnect that the database does not
/// answer is cut by the earlier of the two).
///
/// The bound also discards a slow answer that would have come: while every tick takes longer than
/// this, a revoked session is kept, where the late answer used to close it. That is the price of
/// not waiting for the operating system on a socket that never answers, and it only exists in an
/// outage (a non-administrator's session ends after `SESSION_UNANSWERED_TICK_LIMIT` such ticks
/// in a row, VEZHA-214).
pub(crate) const SESSION_TICK_TIMEOUT: StdDuration = StdDuration::from_secs(10);

/// One tick, bounded: the account status, then the gate of `recheck`; the verdict only. See
/// `WS_REAUTH_INTERVAL`. The watchdog itself uses `session_tick_outcome_within` (it also needs to
/// know whether the tick was answered, VEZHA-214), so this form exists for the tests.
#[cfg(test)]
pub(crate) async fn session_tick(
    state: &AppState,
    user_id: Uuid,
    recheck: &SessionRecheck,
) -> SessionVerdict {
    session_tick_within(state, user_id, recheck, SESSION_TICK_TIMEOUT).await
}

/// `session_tick` with the bound as a parameter (the tests use a short one). What follows
/// describes the tick of `session_tick_outcome_within`, which does the work.
///
/// A database that drops packets (no RST: a firewall, a dead route, a failed-over node) does
/// not fail a statement, it never answers it, and the single connection of the pool is shared:
/// without this bound the tick waits for the operating system to give up on the socket, and the
/// session it guards outlives its revocation for that long (VEZHA-218). On expiry the tick
/// decides what it decides for a 503: KEEP, with a warning, and the next tick asks again.
///
/// The tick future is dropped when the bound runs out. That is safe for what it holds: its share
/// of the connection is released, a statement in flight is cancelled by dropping (the driver
/// discards the late answer and the protocol stays in step), and a reconnect in progress is
/// abandoned before it replaces anything. What is NOT safe is asking the same connection again:
/// the statement may sit unanswered in front of every later one, and the socket looks open. So
/// the pool is told (`PgPool::mark_stalled`) and the next `get()`, the next tick's first step,
/// replaces the connection instead of reusing it. The first tick after the database is
/// reachable again therefore asks on a fresh connection, and a revoked session is closed there.
#[cfg(test)]
pub(crate) async fn session_tick_within(
    state: &AppState,
    user_id: Uuid,
    recheck: &SessionRecheck,
    limit: StdDuration,
) -> SessionVerdict {
    session_tick_outcome_within(state, user_id, recheck, limit)
        .await
        .verdict
}

/// What one tick decided, and whether it could ask at all (VEZHA-214: the watchdog counts the
/// ticks that could not).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TickOutcome {
    pub(crate) verdict: SessionVerdict,
    /// `false`: the tick got no answer it could decide on (the account status could not be read,
    /// the gate's lookup failed, or the bound ran out) and kept the session only for that reason.
    pub(crate) answered: bool,
    /// What this tick learned about the platform-admin flag the session was captured with:
    /// `Some(true)` when the STORED flag is no longer set although the session holds it (a platform
    /// admin demoted since the upgrade), `Some(false)` when it is still as captured, `None` when
    /// the tick did not read it (or the flag is not part of what the session holds). The count
    /// of unanswered ticks keeps the last thing learned (VEZHA-214 QA): an exemption read from the
    /// upgrade alone would outlive a demotion that an answered tick had already seen.
    pub(crate) admin_withdrawn: Option<bool>,
}

impl TickOutcome {
    pub(crate) fn answered(verdict: SessionVerdict) -> Self {
        Self {
            verdict,
            answered: true,
            admin_withdrawn: None,
        }
    }

    pub(crate) fn unanswered() -> Self {
        Self {
            verdict: SessionVerdict::Keep,
            answered: false,
            admin_withdrawn: None,
        }
    }
}

/// `session_tick_within` that also says whether the tick was answered (see [`TickOutcome`]).
pub(crate) async fn session_tick_outcome_within(
    state: &AppState,
    user_id: Uuid,
    recheck: &SessionRecheck,
    limit: StdDuration,
) -> TickOutcome {
    // the connection the tick asked last is the one to condemn, and one the tick's future drops
    // when the bound runs out is closed, not put back in the pool (see `TICK_CONNECTION`)
    let scope = pg_pool::TickScope::session_tick(limit);
    // (VEZHA-35 PG2c-3: every read of a tick is a call of the access port on the directory pool; as `own_attempt` of the in-tree
    // scope above does for the in-tree pool, `as_session_tick` makes the adapter's pool take its connections as the third caller
    // class: a tick that queued behind another caller's failed connect makes an attempt of its own instead of adopting the
    // failure: the first tick after a database that dropped packets is reachable again ends the sessions it must end)
    let tick = TICK_CONNECTION.scope(
        scope.clone(),
        vezha_adapter_postgres::as_session_tick(ask_the_session_gates(state, user_id, recheck)),
    );
    match tokio::time::timeout(limit, tick).await {
        Ok(outcome) => outcome,
        Err(_elapsed) => {
            // (the tick future is gone, the connection it held with it: closed)
            let asked = scope.asked();
            // VEZHA-35 PG2c-4 (the F-1 of the PG2c-3 QA): every read of a tick is a call of the access port (the account's included),
            // whose connection is one of the DIRECTORY pool and is closed by the adapter when the call is dropped under it (`checkout`
            // hands it out condemned until the call ends). What a tick that gave up used to tell the IN-TREE pool (PG2c-3: every
            // connection that existed when it began, the generation report) is not told any more: the in-tree pool verifies an idle
            // connection when it hands it out (`PgPool::take_idle_verified`), so a connection a black hole swallowed is found by the
            // first caller that would use it, whatever asked first. Only a tick that DID put a statement on an in-tree connection (`asked`
            // is its id) still reports that one, as before PG2c-3 (`mark_stalled`).
            let first_report = if asked != 0 {
                state.business_db.mark_stalled(asked)
            } else {
                state.business_db.admit_stalled_tick_log().is_some()
            };
            if first_report {
                tracing::warn!(
                    user_id = %user_id,
                    bound = ?limit,
                    "session re-check got no answer from the database within its bound; keeping the session, the connection is replaced and the next tick asks again",
                );
            } else {
                // one warning per stalled connection, not one per open session and tick
                tracing::debug!(
                    user_id = %user_id,
                    bound = ?limit,
                    "session re-check got no answer from the database within its bound (still stalled)",
                );
            }
            TickOutcome::unanswered()
        }
    }
}

/// The unbounded body of a tick: the account status, then the gate of `recheck`.
pub(crate) async fn ask_the_session_gates(
    state: &AppState,
    user_id: Uuid,
    recheck: &SessionRecheck,
) -> TickOutcome {
    let stored_admin = match read_account_standing(state, &user_id, PausedRule::Refuse).await {
        Ok(AccountRow::Stored { is_admin }) => is_admin,
        // no row: no platform authority either (the user is not known to us)
        Ok(AccountRow::Missing) => false,
        // VEZHA-96: the status could not be read at this tick (the check answers 503
        // then). The session was authorised at its upgrade and a database hiccup must
        // not end every open terminal: keep it, the next tick asks again. (A new upgrade
        // in the same hiccup is refused by the extractor.)
        Err(err) if err.status == StatusCode::SERVICE_UNAVAILABLE => {
            tracing::warn!(
                user_id = %user_id,
                "session re-check could not read the account status; keeping the session until the next tick",
            );
            return TickOutcome::unanswered();
        }
        Err(err) => {
            tracing::info!(
                code = ?err.code,
                user_id = %user_id,
                "session invalidated mid-flight (user blocked/deleted); closing",
            );
            return TickOutcome::answered(SessionVerdict::End);
        }
    };
    // what the stored flag says about the platform authority the session was captured with
    let admin_withdrawn = match recheck {
        SessionRecheck::PlatformAdmin => None,
        SessionRecheck::RemoteControl { auth, .. }
        | SessionRecheck::AdminHistory { auth, .. }
        | SessionRecheck::ServerAccess { auth, .. } => Some(auth.is_admin && !stored_admin),
    };
    let (server_id, gate) = match recheck {
        SessionRecheck::PlatformAdmin => {
            if stored_admin {
                return TickOutcome::answered(SessionVerdict::Keep);
            }
            tracing::info!(
                user_id = %user_id,
                "session invalidated mid-flight (platform admin role withdrawn); closing",
            );
            return TickOutcome::answered(SessionVerdict::End);
        }
        SessionRecheck::RemoteControl { server_id, auth }
        | SessionRecheck::AdminHistory { server_id, auth } => {
            let auth = current_authority(user_id, auth, stored_admin);
            let gate = match verify_server_admin_access(state, *server_id, &auth).await {
                // BERSERK fix batch 2 (VEZHA-146): the second gate of the tunnels' upgrade is
                // asked again too, by the very function the upgrade calls: a server paused, or
                // whose licence lapsed, after the session opened ends it at this tick. Its
                // refusals are 403 (end); a lookup that fails is a 503 and, like every
                // failed lookup of a tick, keeps the session (unanswered). The history stream
                // (`AdminHistory`) never had this gate and does not get it.
                Ok(cluster_id) if matches!(recheck, SessionRecheck::RemoteControl { .. }) => {
                    require_remote_session_allowed(state, *server_id)
                        .await
                        .map(|()| cluster_id)
                }
                other => other,
            };
            (*server_id, gate)
        }
        SessionRecheck::ServerAccess {
            server_id,
            auth,
            full_command_lines,
        } => {
            // VEZHA-219: the platform-admin flag of the upgrade is a snapshot; the tick holds
            // the STORED one (read with the status above, no extra query), and a platform
            // admin who lost it is asked as a non-admin. A token that gave no verdict
            // (`NoClaim`, `Unknown`) never lowered that stored flag, so it cannot lower this.
            let auth = current_authority(user_id, auth, stored_admin);
            (
                *server_id,
                match full_command_lines
                    .as_ref()
                    .filter(|flag| flag.load(AtomicOrdering::SeqCst))
                {
                    // the membership gate and, for a stream that shows full command lines, the
                    // role (one ladder: the answer is the membership's)
                    Some(flag) => {
                        match server_role_allows(
                            state,
                            *server_id,
                            &auth,
                            cluster_role_rank(FULL_COMMAND_LINE_MIN_ROLE),
                        )
                        .await
                        {
                            Ok((cluster_id, allowed)) => {
                                if !allowed {
                                    flag.store(false, AtomicOrdering::SeqCst);
                                    tracing::info!(
                                        user_id = %user_id,
                                        server_id = %server_id,
                                        "live-telemetry stream: the caller is no longer an Admin; command lines are redacted from now on",
                                    );
                                }
                                Ok(cluster_id)
                            }
                            Err(err) => Err(err),
                        }
                    }
                    None => verify_server_access(state, *server_id, &auth).await,
                },
            )
        }
    };
    // a gate that could not ask (a failed lookup: 500, an unreadable status: 503) kept the
    // session without deciding anything: that tick was not answered
    let answered = !matches!(&gate, Err(err) if !is_access_refusal(err));
    TickOutcome {
        verdict: gate_verdict(user_id, server_id, gate),
        answered,
        admin_withdrawn,
    }
}

/// The authority a session holds at this tick (VEZHA-219): the one captured at its upgrade,
/// except that a captured platform admin (`is_admin`) whose STORED flag is no longer true has
/// lost that part of it. The gate is then asked as a non-admin: the cluster side of the
/// user (the Owner, a member, a grant) is decided as ever, and a user who had nothing but the
/// platform flag is refused (403) and ends. A session captured without the flag is never
/// touched: the flag cannot give it anything it did not have, so it cannot take anything.
pub(crate) fn current_authority(
    user_id: Uuid,
    captured: &AuthContext,
    stored_admin: bool,
) -> AuthContext {
    if captured.is_admin && !stored_admin {
        tracing::debug!(
            user_id = %user_id,
            "session re-check: the platform admin role is withdrawn; asking the gate as a non-admin",
        );
        return AuthContext {
            user_id: captured.user_id,
            is_admin: false,
        };
    }
    captured.clone()
}

/// What a tick decides from the answer of the gate: only a REFUSAL (403, 404) ends the
/// session; an answer that is not one (a failed lookup: 500, an unavailable status: 503)
/// keeps it and is logged at warn. Kept apart from `session_tick` so the table of answers
/// is a plain function.
pub(crate) fn gate_verdict(
    user_id: Uuid,
    server_id: Uuid,
    gate: Result<Uuid, ApiError>,
) -> SessionVerdict {
    match gate {
        Ok(_) => SessionVerdict::Keep,
        Err(err) if is_access_refusal(&err) => {
            tracing::info!(
                code = format_args!("0x{:08X}", err.code),
                user_id = %user_id,
                %server_id,
                "session invalidated mid-flight (access to the server withdrawn); closing",
            );
            SessionVerdict::End
        }
        // The gate could not answer (a database error): not a refusal. Keep the session.
        Err(err) => {
            tracing::warn!(
                code = format_args!("0x{:08X}", err.code),
                user_id = %user_id,
                %server_id,
                "session re-check of the server access failed; keeping the session until the next tick",
            );
            SessionVerdict::Keep
        }
    }
}

/// Resolves when a tick decides the session must end (never otherwise). Shared by the
/// WebSocket wrapper below and the SSE stream (`take_until`).
pub(crate) async fn session_watchdog(
    state: Arc<AppState>,
    user_id: Uuid,
    recheck: SessionRecheck,
) -> abuse_limits::SessionEnd {
    session_watchdog_within(state, user_id, recheck, SESSION_TICK_TIMEOUT).await
}

/// `session_watchdog` with the bound of one tick as a parameter (the tests use a short one).
/// Returns why the session ended: the maximum age (`SessionEnd::MaxAge`) or a withdrawal.
pub(crate) async fn session_watchdog_within(
    state: Arc<AppState>,
    user_id: Uuid,
    recheck: SessionRecheck,
    tick_limit: StdDuration,
) -> abuse_limits::SessionEnd {
    #[cfg(test)]
    let _live = tick_probe::Live::start();
    let mut interval = tokio::time::interval(WS_REAUTH_INTERVAL);
    interval.tick().await; // skip immediate first tick
    let mut grace = UnansweredTicks::default();
    // VEZHA-22 (E): the maximum age of a remote-control session (`WS_MAX_SESSION_SECS`), counted
    // from here (the upgrade). It is raced against the WHOLE tick (biased: the age wins when both
    // are ready), so a session does not outlive it by up to a minute, nor by a tick that is slow
    // in the database or at the identity provider (VEZHA-22 fix batch 2).
    let max_age = session_max_age(&state, &recheck);
    let age_limit = async {
        match max_age {
            Some(age) => tokio::time::sleep(age).await,
            None => std::future::pending::<()>().await,
        }
    };
    tokio::pin!(age_limit);
    loop {
        let tick = async {
            interval.tick().await;
            #[cfg(test)]
            let mut probe = tick_probe::Tick::begin();
            let outcome = session_tick_outcome_within(&state, user_id, &recheck, tick_limit).await;
            #[cfg(test)]
            probe.outcome(outcome.answered);
            grace.learn(&outcome);
            let verdict = grace.after_tick(
                outcome,
                state.session_unanswered_tick_limit,
                recheck.holds_admin_authority(grace.admin_withdrawn),
            );
            if verdict == SessionVerdict::End {
                if outcome.verdict == SessionVerdict::Keep {
                    tracing::warn!(
                        user_id = %user_id,
                        unanswered_ticks = grace.count,
                        limit = state.session_unanswered_tick_limit,
                        "session ended: the re-check could not be answered for too many ticks in a row (SESSION_UNANSWERED_TICK_LIMIT); the session is not an administrator's",
                    );
                }
                return true;
            }
            // VEZHA-22 (E): an account disabled or deleted at the IDENTITY PROVIDER ends the
            // session too (see `idp_standing`). Asked after our own database (a session our
            // database already ends does not cost a lookup), outside the tick's bound and the
            // unanswered-tick count: a lookup that gets no answer keeps the session (fail open)
            // and never counts toward that limit.
            let idp = state.idp_standing.account(&state.ports, user_id).await;
            if idp.withdraws() {
                tracing::info!(
                    user_id = %user_id,
                    standing = ?idp,
                    "session invalidated mid-flight (the account is disabled or deleted at the identity provider); closing",
                );
                return true;
            }
            false
        };
        tokio::select! {
            biased;
            _ = &mut age_limit => {
                tracing::info!(
                    user_id = %user_id,
                    max_age_secs = max_age.map_or(0, |age| age.as_secs()),
                    "session ended: it reached its maximum age (WS_MAX_SESSION_SECS)",
                );
                return abuse_limits::SessionEnd::MaxAge;
            }
            ended = tick => {
                if ended {
                    return abuse_limits::SessionEnd::Withdrawn;
                }
            }
        }
    }
}

/// What a test can see of the session watchdogs of ITS runtime (VEZHA-36 O6e, F-3 of the O6d QA):
/// how many watchdogs are alive, how many ticks have begun, how many are still running and how many
/// of the ticks could not be answered. Test-only (`#[cfg(test)]`): the production watchdog is the
/// same code without it. The counters are THREAD-LOCAL, so every test (the streaming tier runs each
/// on its own current-thread runtime, the watchdogs are tasks of that thread) reads its own
/// watchdogs only. A test that moved the watchdogs to other threads would see none of them, and a round with
/// no counted watchdog reads as over AND answered at once (`a_round_with_no_watchdog_is_over_at_once_and_answered`):
/// the test would give up after `STEP` ("still open ... after every tick was answered"), it would not wait.
/// Not reachable today: the helpers that read a round call `tokio::time::pause`, which needs a current-thread
/// runtime, so every watchdog is a task of the test's own thread.
///
/// Why: a test that revoked a session and jumped the clock could not tell a tick that was never
/// answered (the database was too slow: the session is kept BY DESIGN and the next tick asks again)
/// from a tick that was answered and did not end the session (a defect); it had to wait for the
/// next tick in both cases, so a revocation that came one, two or three ticks late passed.
#[cfg(test)]
pub(crate) mod tick_probe {
    use std::cell::Cell;

    thread_local! {
        static WATCHDOGS: Cell<usize> = const { Cell::new(0) };
        static BEGUN: Cell<u64> = const { Cell::new(0) };
        static RUNNING: Cell<usize> = const { Cell::new(0) };
        static UNANSWERED: Cell<u64> = const { Cell::new(0) };
    }

    fn bump(counter: &'static std::thread::LocalKey<Cell<u64>>) {
        counter.with(|n| n.set(n.get() + 1));
    }

    fn adjust(counter: &'static std::thread::LocalKey<Cell<usize>>, up: bool) {
        counter.with(|n| {
            n.set(if up {
                n.get() + 1
            } else {
                n.get().saturating_sub(1)
            })
        });
    }

    /// A watchdog is alive from its first poll to its end (or to the drop of its future).
    pub(super) struct Live;

    impl Live {
        pub(super) fn start() -> Self {
            adjust(&WATCHDOGS, true);
            Self
        }
    }

    impl Drop for Live {
        fn drop(&mut self) {
            adjust(&WATCHDOGS, false);
        }
    }

    /// One tick, from the moment the interval fired to the end of everything the tick does (the
    /// gate, the identity provider's standing): a tick whose future is dropped before it was
    /// answered counts as unanswered.
    pub(super) struct Tick {
        answered: bool,
    }

    impl Tick {
        pub(super) fn begin() -> Self {
            bump(&BEGUN);
            adjust(&RUNNING, true);
            Self { answered: false }
        }

        pub(super) fn outcome(&mut self, answered: bool) {
            self.answered = answered;
        }
    }

    impl Drop for Tick {
        fn drop(&mut self) {
            adjust(&RUNNING, false);
            if !self.answered {
                bump(&UNANSWERED);
            }
        }
    }

    /// The state of the watchdogs when a test is about to jump the clock: the jump makes EVERY live
    /// watchdog tick once (a jump of 61 s over an interval of 60 s: one missed tick, `Burst`).
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct Round {
        watchdogs: usize,
        begun: u64,
        unanswered: u64,
    }

    /// Call right before the jump.
    pub(crate) fn round_begins() -> Round {
        Round {
            watchdogs: WATCHDOGS.with(Cell::get),
            begun: BEGUN.with(Cell::get),
            unanswered: UNANSWERED.with(Cell::get),
        }
    }

    impl Round {
        /// Every watchdog that was alive at the jump has begun its tick, and no tick is running:
        /// the round is over (a tick that began before the jump keeps it open until it is done).
        fn is_over(&self) -> bool {
            let begun = BEGUN.with(Cell::get) - self.begun;
            begun >= self.watchdogs as u64 && RUNNING.with(Cell::get) == 0
        }

        /// The round is over and every tick of it got an answer from the database: a session that is
        /// still open now was kept by an ANSWER, not for want of one, so it will not be ended by
        /// waiting for a later tick. Reads false while any tick of the round is unanswered, however
        /// late, and while the round is not over.
        pub(crate) fn every_tick_was_answered(&self) -> bool {
            self.is_over() && UNANSWERED.with(Cell::get) == self.unanswered
        }
    }

    mod tests {
        use super::*;

        #[test]
        fn a_round_with_no_watchdog_is_over_at_once_and_answered() {
            let round = round_begins();
            assert!(round.every_tick_was_answered());
        }

        #[test]
        fn a_round_is_over_when_every_live_watchdog_has_ticked_and_none_is_running() {
            let (first, second) = (Live::start(), Live::start());
            let round = round_begins();
            assert!(!round.every_tick_was_answered(), "no tick has begun");
            let mut tick = Tick::begin();
            tick.outcome(true);
            assert!(
                !round.every_tick_was_answered(),
                "one tick is running and one has not begun"
            );
            drop(tick);
            assert!(
                !round.every_tick_was_answered(),
                "the second watchdog has not ticked"
            );
            let mut tick = Tick::begin();
            tick.outcome(true);
            assert!(
                !round.every_tick_was_answered(),
                "the second tick is running"
            );
            drop(tick);
            assert!(round.every_tick_was_answered());
            drop((first, second));
        }

        #[test]
        fn one_unanswered_tick_keeps_the_round_from_ever_reading_answered() {
            let watchdog = Live::start();
            let round = round_begins();
            let mut tick = Tick::begin();
            tick.outcome(false);
            drop(tick);
            assert!(!round.every_tick_was_answered());
            drop(watchdog);
            assert!(!round.every_tick_was_answered(), "the count stays");
        }

        #[test]
        fn a_tick_dropped_before_its_outcome_is_unanswered() {
            let watchdog = Live::start();
            let round = round_begins();
            drop(Tick::begin());
            assert!(!round.every_tick_was_answered());
            drop(watchdog);
        }

        #[test]
        fn a_tick_that_began_before_the_jump_keeps_the_round_open_but_is_not_its_tick() {
            let watchdog = Live::start();
            let earlier = Tick::begin();
            let round = round_begins();
            let mut mine = Tick::begin();
            mine.outcome(true);
            drop(mine);
            assert!(
                !round.every_tick_was_answered(),
                "the earlier tick is still running"
            );
            let mut earlier = earlier;
            earlier.outcome(true);
            drop(earlier);
            assert!(round.every_tick_was_answered());
            drop(watchdog);
        }

        #[test]
        fn the_counters_belong_to_the_thread() {
            let _watchdog = Live::start();
            let round = round_begins();
            std::thread::spawn(|| {
                let _other = Live::start();
                let other = round_begins();
                let mut tick = Tick::begin();
                tick.outcome(true);
                drop(tick);
                assert!(other.every_tick_was_answered());
            })
            .join()
            .expect("the other thread");
            assert!(
                !round.every_tick_was_answered(),
                "this thread's watchdog has not ticked"
            );
        }
    }
}

/// The maximum age of the session `recheck` guards: `WS_MAX_SESSION_SECS` for the three
/// remote-control tunnels (terminal, VNC, docker exec: root-level control of a host), none for the
/// dashboard and the two SSE streams (a read-only view; the watchdog still asks every tick).
///
/// What is NOT a bound, on purpose: the ACCESS TOKEN's expiry. A terminal outlives the 5-minute
/// token (the SPA refreshes the cookie out of band, the session was authorised at its upgrade and
/// the watchdog re-asks our database and the identity provider every minute), so the token's
/// `exp` is not read here; the maximum age is what bounds a session whose account stays valid.
pub(crate) fn session_max_age(state: &AppState, recheck: &SessionRecheck) -> Option<StdDuration> {
    match recheck {
        SessionRecheck::RemoteControl { .. } => state.abuse.settings.ws_max_session,
        SessionRecheck::PlatformAdmin
        | SessionRecheck::AdminHistory { .. }
        | SessionRecheck::ServerAccess { .. } => None,
    }
}

/// The default of `SESSION_UNANSWERED_TICK_LIMIT` (VEZHA-214): the number of CONSECUTIVE
/// watchdog ticks that could not be answered (the database could not be asked) after which the
/// session of a non-administrator ends. 5 ticks of 60 s = about 5 minutes of outage. This is
/// the conservative default of a decision that is the OWNER'S (VEZHA-214 left it open: without
/// a bound a user revoked while a session-holding process cannot reach the database keeps the
/// session for the outage plus up to a minute; a bound also ends sessions that a short
/// outage should not). It is changed with the environment variable, no rebuild: a larger number
/// is a longer grace, 0 turns the bound off (the behaviour before VEZHA-214).
pub(crate) const DEFAULT_SESSION_UNANSWERED_TICK_LIMIT: u32 = 5;

/// The largest value of `SESSION_UNANSWERED_TICK_LIMIT`: 1440 ticks of 60 s = one day. Start-up
/// refuses more (a typo such as 100000 would be "never" by another name).
pub(crate) const MAX_SESSION_UNANSWERED_TICK_LIMIT: u32 = 1440;

/// Reads `SESSION_UNANSWERED_TICK_LIMIT`: unset or blank = the default, otherwise a whole number
/// from 0 (no bound) to `MAX_SESSION_UNANSWERED_TICK_LIMIT`; anything else is an error that
/// stops the start-up (the same rule as `TRUSTED_PROXY_COUNT`).
pub(crate) fn parse_session_unanswered_tick_limit(raw: Option<&str>) -> Result<u32, String> {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(DEFAULT_SESSION_UNANSWERED_TICK_LIMIT);
    };
    match raw.parse::<u32>() {
        Ok(limit) if limit <= MAX_SESSION_UNANSWERED_TICK_LIMIT => Ok(limit),
        _ => Err(format!(
            "SESSION_UNANSWERED_TICK_LIMIT must be a whole number from 0 (no bound) to \
             {MAX_SESSION_UNANSWERED_TICK_LIMIT} (consecutive 60 s watchdog ticks that could not \
             reach the database before a non-administrator's session ends), got {raw:?}"
        )),
    }
}

/// The count of consecutive unanswered ticks of ONE session (VEZHA-214).
#[derive(Default)]
pub(crate) struct UnansweredTicks {
    pub(crate) count: u32,
    /// The last thing a tick learned about the session's platform-admin flag (`TickOutcome::admin_withdrawn`):
    /// once a tick has seen it withdrawn, the session is no administrator's for the count, whatever
    /// the authority of its upgrade said.
    pub(crate) admin_withdrawn: bool,
}

impl UnansweredTicks {
    /// Remembers what the tick learned about the session's platform-admin flag; call it BEFORE
    /// asking `SessionRecheck::holds_admin_authority(self.admin_withdrawn)` for the tick.
    pub(crate) fn learn(&mut self, outcome: &TickOutcome) {
        if let Some(withdrawn) = outcome.admin_withdrawn {
            self.admin_withdrawn = withdrawn;
        }
    }

    /// Takes the outcome of a tick and decides: a tick that decided something ends or keeps the
    /// session as it said and RESETS the count (the database answered, so the revocation check
    /// works again); an unanswered one adds to the count and ends the session of a
    /// non-administrator once the count reaches `limit` (0 = no bound). `admin` sessions
    /// (`SessionRecheck::holds_admin_authority`) are never ended by the count: their tunnels
    /// are the repair terminals of an outage.
    pub(crate) fn after_tick(
        &mut self,
        outcome: TickOutcome,
        limit: u32,
        admin: bool,
    ) -> SessionVerdict {
        if outcome.answered {
            self.count = 0;
            return outcome.verdict;
        }
        self.count = self.count.saturating_add(1);
        if limit > 0 && self.count >= limit && !admin {
            return SessionVerdict::End;
        }
        outcome.verdict
    }
}

/// Runs `session` until it ends or the watchdog ends it; says which (`SessionEnd`). The session
/// future is dropped when this returns: a handler that wants to tell the browser why (the maximum
/// age) keeps the socket outside the future (`&mut socket`) and writes to it afterwards.
pub(crate) async fn run_ws_with_session_watchdog<F>(
    state: Arc<AppState>,
    user_id: Uuid,
    recheck: SessionRecheck,
    session: F,
) -> abuse_limits::SessionEnd
where
    F: std::future::Future<Output = ()>,
{
    let watchdog = session_watchdog(state, user_id, recheck);
    tokio::pin!(session);
    tokio::pin!(watchdog);
    tokio::select! {
        _ = &mut session => abuse_limits::SessionEnd::SessionOver,
        end = &mut watchdog => {
            // the session future is dropped with this function; a socket it only borrowed stays
            end
        }
    }
}
