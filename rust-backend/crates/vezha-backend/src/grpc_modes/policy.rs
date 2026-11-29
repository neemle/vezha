use vezha_domain::licence_resolver::Assignment;
use vezha_domain::policy::{
    GeoDecision, GeoLookup, GeoPlace, GeoRule, GeoRuleSet, GeoUndecided, LicenceFacts,
    LicenceOfServer, PolicyFacts, decide_licence, decide_policy,
};

use super::*;
use crate::datetime::Day;

pub(crate) struct ServerPolicy {
    pub(crate) ingest_mode: i32,
    pub(crate) ignore_reasons: Vec<i32>,
    pub(super) effective_license: i32,
    pub(super) license_expires_at: Option<prost_types::Timestamp>,
    pub(super) ip_mismatch_policy: i32,
    pub(super) effective_ip: String,
    pub(crate) pinned_ip: String,
    /// `servers.ip_stick_mode` as the policy statement read it (the pin step skips its write by it).
    pub(super) ip_stick_mode: bool,
    pub(super) enabled_collectors: Vec<String>,
    /// The standing of the server's owner, read by the same statement (VEZHA-163: the 30 s
    /// refresh of a live stream judges the owner with the row it reads anyway, not with a second
    /// query per stream).
    pub(super) owner: vezha_domain::access::OwnerStanding,
    /// `Some` when geo rules apply and the check could not be made (VEZHA-161 TL review). The
    /// hello refuses on it (`resolve_hello_policy`); the 30 s refresh of a live stream decides
    /// what to do with it by its cause (`run_policy_loop`), and the rest of the policy above is
    /// valid either way (the owner gate, the licence, the collectors do not wait for the geo step).
    pub(super) geo_undecided: Option<GeoUndecided>,
}

/// The policy of a HELLO: the policy of `resolve_server_policy`, or the fixed refusal when the
/// geo check cannot be made (fail closed, VEZHA-161).
pub(crate) async fn resolve_hello_policy(
    db: &Client,
    server_id: Uuid,
    client_ip: Option<IpAddr>,
    geoip: Option<&maxminddb::Reader<Vec<u8>>>,
) -> Result<ServerPolicy, Status> {
    let policy = resolve_server_policy(db, server_id, client_ip, geoip).await?;
    if let Some(undecided) = policy.geo_undecided {
        if let Some(held_back) = GEO_UNDECIDED_LOG.due(std::time::Instant::now()) {
            warn!(
                reason = undecided.as_str(),
                held_back,
                "geo blocks are configured and the check could not be made: the hello is refused (fail closed). Logged at most once every 10 seconds"
            );
        }
        return Err(undecided.status());
    }
    Ok(policy)
}

/// The policy of a server: LOAD the facts (`load_policy_facts`, SQL and the GeoIP lookup), DECIDE
/// (`vezha_domain::policy::decide_policy`, pure), then log and map the decision to the wire values
/// (VEZHA-34 D2). A geo check that cannot be made does NOT fail this function: it is reported in
/// `ServerPolicy::geo_undecided` and the rest of the policy is complete.
pub(super) async fn resolve_server_policy(
    db: &Client,
    server_id: Uuid,
    client_ip: Option<IpAddr>,
    geoip: Option<&maxminddb::Reader<Vec<u8>>>,
) -> Result<ServerPolicy, Status> {
    let read = load_policy_facts(db, server_id, client_ip, geoip).await?;
    let decision = decide_policy(&read.facts);

    if decision.unknown_licence_levels > 0 && first_unknown_level_warning(read.owner_id) {
        warn!(
            %server_id,
            owner_id = %read.owner_id,
            unknown = decision.unknown_licence_levels,
            "licence assignment with a level the platform does not know licenses nothing",
        );
    }
    if decision.geo == GeoDecision::Blocked {
        info!("geo blocked");
    }
    // the hello and the 30 s refresh both come through this function, so they agree (see `ip_stick`)
    if read.facts.ip_mismatch {
        note_ip_mismatch(server_id, &read.effective_ip, &read.pinned_ip);
    }

    let mode = wire_ingest_mode(decision.ingest_mode);
    let reasons: Vec<i32> = decision
        .ignore_reasons
        .iter()
        .map(|reason| wire_ignore_reason(*reason))
        .collect();
    let (eff_license, expires) = match decision.licence {
        Some(licence) => (
            licence.level.proto(),
            Some(to_prost_timestamp(datetime::end_of_day(licence.expires_on))),
        ),
        None => (0, None),
    };

    info!(
        %server_id,
        client_ip = %read.effective_ip,
        %eff_license,
        platform_paused = %read.facts.platform_paused,
        db_ingest = %read.facts.stored_ingest_mode,
        mode,
        ?reasons,
        "resolved server policy",
    );

    Ok(ServerPolicy {
        ingest_mode: mode,
        ignore_reasons: reasons,
        effective_license: eff_license,
        license_expires_at: expires,
        ip_mismatch_policy: wire_ip_mismatch_policy(decision.ip_mismatch_policy),
        effective_ip: read.effective_ip,
        pinned_ip: read.pinned_ip,
        ip_stick_mode: read.ip_stick_mode,
        enabled_collectors: read.enabled_collectors,
        owner: read.owner,
        geo_undecided: match decision.geo {
            GeoDecision::Undecided(cause) => Some(cause),
            GeoDecision::Allowed | GeoDecision::Blocked => None,
        },
    })
}

/// What the statements of `load_policy_facts` read of one server: the facts `decide_policy` judges and
/// the values that pass through to `ServerPolicy` unjudged.
struct PolicyRead {
    facts: PolicyFacts,
    owner: vezha_domain::access::OwnerStanding,
    owner_id: Uuid,
    pinned_ip: String,
    ip_stick_mode: bool,
    enabled_collectors: Vec<String>,
    /// The client address as text (the empty text when none was resolved).
    effective_ip: String,
}

/// The loader half of `resolve_server_policy` (VEZHA-34 D2): SQL and the GeoIP lookup, no rule. It
/// reads in this order, as the function did before the split: the server row with the owner's standing,
/// the licence (only for an owner who may run agents), the geo rules and, when rules apply, the lookup of
/// the address, the owner's IP mismatch policy. The only choice it makes is WHAT TO READ.
async fn load_policy_facts(
    db: &Client,
    server_id: Uuid,
    client_ip: Option<IpAddr>,
    geoip: Option<&maxminddb::Reader<Vec<u8>>>,
) -> Result<PolicyRead, Status> {
    let row = db
        .query_opt(
            &format!(
                "SELECT s.cluster_id, s.platform_paused, \
                        COALESCE(s.pinned_ip, '') AS pinned_ip, s.ip_stick_mode, \
                        s.ingest_mode, c.owner_id, \
                        c.enabled_collectors_json, {} \
                 FROM servers s \
                 JOIN clusters c ON c.id = s.cluster_id \
                 LEFT JOIN app_users u ON u.id = c.owner_id \
                 WHERE s.id = $1",
                crate::owner_standing::COLUMNS
            ),
            &[&server_id],
        )
        .await
        .map_err(db_status)?
        .ok_or_else(|| fixed(Code::NotFound, "[0x000C0009] Server not found"))?;
    let owner = crate::owner_standing::standing_of(&row);

    let owner_id: Uuid = row.get("owner_id");
    let platform_paused: bool = row.get("platform_paused");
    let pinned_ip: String = row.get("pinned_ip");
    let ip_stick_mode: bool = row.get("ip_stick_mode");
    let db_ingest: String = row.get("ingest_mode");
    let enabled_collectors_raw: Option<String> =
        row.try_get("enabled_collectors_json").ok().flatten();
    let enabled_collectors: Vec<String> = enabled_collectors_raw
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();

    // The licence is read only for an owner who may run agents (VEZHA-163 + VEZHA-162): the
    // hello has refused an owner who is out before it gets here, and the 30 s refresh ends the
    // stream for one right after this call, sending and caching nothing; so for an owner who is
    // out the licence is not read at all (no query, no unknown-level warning for that owner).
    let licence = if owner.state.may_run_agents() {
        load_licence_facts(db, server_id).await.map_err(db_status)?
    } else {
        None
    };

    let effective_ip = client_ip.map(|ip| ip.to_string()).unwrap_or_default();

    let geo = load_geo_facts(db, geoip, client_ip, owner_id).await;

    // VEZHA-1: whether a server that must stick to its address (`ip_stick_mode` off) is now reached
    // from another one (the rule is `ip_stick::is_mismatch`; what it means for the policy is decided
    // by `decide_policy`).
    let ip_mismatch = vezha_domain::ip_stick::is_mismatch(ip_stick_mode, &pinned_ip, client_ip);

    let ip_mismatch_policy = load_ip_mismatch_policy(db, owner_id).await;

    Ok(PolicyRead {
        facts: PolicyFacts {
            platform_paused,
            stored_ingest_mode: db_ingest,
            licence,
            geo,
            ip_mismatch,
            ip_mismatch_policy,
        },
        owner,
        owner_id,
        pinned_ip,
        ip_stick_mode,
        enabled_collectors,
        effective_ip,
    })
}

/// The owners whose unknown licence level has been warned about (VEZHA-162): the policy is
/// resolved again every 30 s per server, and one bad row must not fill the log.
static UNKNOWN_LEVEL_WARNED: std::sync::OnceLock<Mutex<std::collections::HashSet<Uuid>>> =
    std::sync::OnceLock::new();

/// An upper bound on the owners remembered, so that the set cannot grow without limit.
const UNKNOWN_LEVEL_WARNED_MAX: usize = 4096;

/// True the first time `owner_id` is seen (and while there is room to remember it).
fn first_unknown_level_warning(owner_id: Uuid) -> bool {
    let mut seen = UNKNOWN_LEVEL_WARNED
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    seen.len() < UNKNOWN_LEVEL_WARNED_MAX && seen.insert(owner_id)
}

/// The licence a server holds today, as the ONE loader every licence answer uses (VEZHA-162):
/// the handshake and the 30 s refresh (`load_policy_facts`), the licence-days metrics
/// (`compute_license_days`, the alert evaluator's `license.days_until_expiry`) and the HTTP
/// side's effective level (`try_effective_license_level`: the displayed level and the Total
/// gate). The statement (`load_licence_facts`) and the judgement (`vezha_domain::policy::decide_licence`,
/// VEZHA-34 D2) are the two halves.
pub(crate) async fn load_licence_of_server(
    db: &Client,
    server_id: Uuid,
) -> Result<LicenceOfServer, tokio_postgres::Error> {
    Ok(decide_licence(
        load_licence_facts(db, server_id).await?.as_ref(),
    ))
}

/// The loader of the licence of a server: ALL the assignments of the server in one statement, in a
/// deterministic order, together with the database's own `CURRENT_DATE` (VEZHA-180: the date the
/// licence is judged by is the database's, so the count cannot disagree with the licence check by a
/// day when the database's time zone is not UTC); `None` when the server has no assignment at all.
async fn load_licence_facts(
    db: &Client,
    server_id: Uuid,
) -> Result<Option<LicenceFacts>, tokio_postgres::Error> {
    let rows = db
        .query(
            "SELECT CURRENT_DATE AS db_date, l.level, l.start_date, l.end_date, l.is_active, \
                    (l.paused_at IS NOT NULL) AS paused, (l.deleted_at IS NOT NULL) AS deleted, \
                    sla.activates_at, (sla.deactivated_at IS NOT NULL) AS deactivated \
             FROM server_license_assignments sla \
             JOIN licenses l ON l.id = sla.license_id \
             WHERE sla.server_id = $1 \
             ORDER BY sla.activates_at DESC, sla.created_at DESC, sla.id",
            &[&server_id],
        )
        .await?;
    let Some(first) = rows.first() else {
        return Ok(None);
    };
    let db_date: Day = first.get("db_date");
    let assignments: Vec<Assignment> = rows
        .iter()
        .map(|r| Assignment {
            level: r.get("level"),
            start_date: r.get("start_date"),
            end_date: r.get("end_date"),
            is_active: r.get("is_active"),
            paused: r.get("paused"),
            deleted: r.get("deleted"),
            activates_at: r.get("activates_at"),
            deactivated: r.get("deactivated"),
        })
        .collect();
    Ok(Some(LicenceFacts {
        judged_on: db_date,
        assignments,
    }))
}

/// The text of the refusal of a hello whose geo check could not be made (VEZHA-161): blocks are
/// configured and the address of the caller cannot be placed (no GeoIP database, no address, an
/// address the database does not know, an IPv6 address against an IPv4 database) or the block
/// tables cannot be read. gRPC `Unavailable` (the 503 of this protocol), a fixed text that names
/// no cause: a caller must not learn which rule, which table or which database state refused it
/// (the cause goes to the server log, one word). A caller that IS blocked is not refused: it is
/// admitted with ingest `Ignore` and the reason `GeoBlocked` (the 403 of this protocol), which
/// is a different answer.
pub(super) const GEO_UNDECIDED_TEXT: &str =
    "[0x000C0019] the client address could not be verified right now, try again later";

/// The refusal of a hello whose geo check could not be made. `GeoUndecided` (why a check could not
/// be made, server log only: `as_str`; whether a live stream survives it: `is_transient`) is a rule
/// of the domain crate (`vezha_domain::policy`, VEZHA-34 D2); the status on the wire is the backend's.
pub(super) trait GeoUndecidedStatus {
    /// The refusal: always the same status, whatever the cause.
    fn status(self) -> Status;
}

impl GeoUndecidedStatus for GeoUndecided {
    fn status(self) -> Status {
        fixed(Code::Unavailable, GEO_UNDECIDED_TEXT)
    }
}

/// At most one warning in this long PER SERVER about a stream ignored for an address other than
/// the pinned one (VEZHA-1, F1 of the TL review: a gate keyed by the server id, so several
/// ignored servers are each named; the refresh runs every 30 s per stream). The map of servers
/// is bounded (`IP_MISMATCH_LOG_SERVERS`): beyond it the servers that did not fit share one line
/// per interval.
const IP_MISMATCH_LOG_INTERVAL: StdDuration = StdDuration::from_secs(10);

const IP_MISMATCH_LOG_SERVERS: usize = 1024;

static IP_MISMATCH_LOG: crate::log_gate::KeyedGate<Uuid> =
    crate::log_gate::KeyedGate::new(IP_MISMATCH_LOG_INTERVAL, IP_MISMATCH_LOG_SERVERS);

/// How long the pin of a live stream's address may wait inside the licence-days step of the policy
/// refresh (VEZHA-1 TL review F6 / F8). Far above a keyed single-row write; a test process uses a
/// short one so that a lock held on the row can be shown not to hold the PolicyUpdate back.
#[cfg(not(test))]
const PIN_REFRESH_BOUND: StdDuration = StdDuration::from_secs(5);

#[cfg(test)]
const PIN_REFRESH_BOUND: StdDuration = StdDuration::from_secs(1);

/// At most one warning in this long about a pin that could not be written (VEZHA-1).
const PIN_FAILED_LOG_INTERVAL: StdDuration = StdDuration::from_secs(30);

static PIN_FAILED_LOG: crate::log_gate::IntervalGate =
    crate::log_gate::IntervalGate::new(PIN_FAILED_LOG_INTERVAL);

/// At most one warning in this long about hellos refused because a geo check could not be made.
const GEO_UNDECIDED_LOG_INTERVAL: StdDuration = StdDuration::from_secs(10);

static GEO_UNDECIDED_LOG: crate::log_gate::IntervalGate =
    crate::log_gate::IntervalGate::new(GEO_UNDECIDED_LOG_INTERVAL);

/// At most one warning in this long about live streams whose geo check could not be made at the
/// policy refresh (one gate for all the streams: the refresh runs every 30 s per stream).
const GEO_REFRESH_LOG_INTERVAL: StdDuration = StdDuration::from_secs(30);

static GEO_REFRESH_UNDECIDED_LOG: crate::log_gate::IntervalGate =
    crate::log_gate::IntervalGate::new(GEO_REFRESH_LOG_INTERVAL);

/// The geo and IP rules that apply to an owner's hello: the owner's own blocks and the global
/// blocks of the types the ingress enforces (`Ingress`, `Total`); `None` when a block table cannot
/// be read (`GeoRuleSet::Unreadable`: it is not known whether any rule applies).
async fn load_geo_rules(db: &Client, owner_id: Uuid) -> Option<Vec<GeoRule>> {
    let owner_rows = db
        .query(
            "SELECT level, code FROM geo_blocks \
             WHERE customer_id = $1",
            &[&owner_id],
        )
        .await
        .ok()?;
    let global_rows = db
        .query(
            "SELECT level, code FROM global_geo_blocks \
             WHERE block_type IN ('Ingress', 'Total')",
            &[],
        )
        .await
        .ok()?;
    Some(
        owner_rows
            .iter()
            .chain(global_rows.iter())
            .map(|row| GeoRule {
                level: row.get("level"),
                code: row.get("code"),
            })
            .collect(),
    )
}

/// The loader half of the geo check of a hello (VEZHA-161, FAIL CLOSED; the decision is
/// `vezha_domain::policy::decide_geo`, VEZHA-34 D2).
///
/// * The rules are read first. With none (no owner block, no global block the ingress enforces)
///   nothing is blocked and neither the address nor the GeoIP database is needed: an empty
///   configuration works with no database at all (`GeoRuleSet::NoRules`).
/// * With rules, the check needs the address (`client_ip`: the TCP peer or, behind a trusted
///   proxy, the right-most untrusted `x-forwarded-for` entry; never what the agent says of
///   itself) and an answer of the GeoIP database for it (`lookup_geo_place`). Whatever is missing
///   leaves the check undecided (`GeoUndecided`): no database, no address, no record for the
///   address, an IPv6 address the (IPv4-only) database cannot be asked about. An IPv4-mapped IPv6
///   address is the IPv4 address.
/// * A blocked address is not refused: the server is told to ignore the stream
///   (ingest mode 2, reason GeoBlocked).
pub(super) async fn load_geo_facts(
    db: &Client,
    geoip: Option<&maxminddb::Reader<Vec<u8>>>,
    client_ip: Option<IpAddr>,
    owner_id: Uuid,
) -> GeoRuleSet {
    let Some(rules) = load_geo_rules(db, owner_id).await else {
        return GeoRuleSet::Unreadable;
    };
    if rules.is_empty() {
        return GeoRuleSet::NoRules;
    }
    GeoRuleSet::Rules {
        rules,
        lookup: lookup_geo_place(geoip, client_ip),
    }
}

/// The lookup of the client address in the GeoIP database, asked only when rules apply.
pub(super) fn lookup_geo_place(
    geoip: Option<&maxminddb::Reader<Vec<u8>>>,
    client_ip: Option<IpAddr>,
) -> GeoLookup {
    let Some(reader) = geoip else {
        return GeoLookup::NoDatabase;
    };
    let Some(ip) = client_ip.map(|ip| ip.to_canonical()) else {
        return GeoLookup::NoAddress;
    };
    if ip.is_ipv6() && reader.metadata.ip_version == 4 {
        return GeoLookup::Ipv6AgainstIpv4Database;
    }
    let Ok(found) = reader.lookup(ip) else {
        return GeoLookup::LookupFailed;
    };
    let Ok(decoded) = found.decode::<maxminddb::geoip2::City>() else {
        return GeoLookup::LookupFailed;
    };
    let Some(city) = decoded else {
        return GeoLookup::NotFound;
    };
    let country = city.country.iso_code.unwrap_or("??");
    let continent = city.continent.code.unwrap_or("??");
    info!(%ip, %country, %continent, "geo lookup result");
    GeoLookup::Found(GeoPlace {
        continent: city.continent.code.map(str::to_owned),
        country: city.country.iso_code.map(str::to_owned),
        subdivision: city
            .subdivisions
            .first()
            .and_then(|s| s.iso_code)
            .map(str::to_owned),
        city: city.city.names.english.map(str::to_owned),
    })
}

/// The owner's IP mismatch policy as stored (`app_users.ip_mismatch_policy`); `None` when the
/// statement fails or the owner has no row (`decide_ip_mismatch_policy` reads that as Allow).
async fn load_ip_mismatch_policy(db: &Client, owner_id: Uuid) -> Option<String> {
    let row = db
        .query_opt(
            "SELECT ip_mismatch_policy FROM app_users \
             WHERE id = $1",
            &[&owner_id],
        )
        .await
        .ok()
        .flatten();
    row.map(|r| r.get("ip_mismatch_policy"))
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_policy_loop(
    pool: &crate::PgPool,
    hub: &AgentHub,
    server_id: Uuid,
    generation: StreamGeneration,
    client_ip: Option<IpAddr>,
    geoip: Option<&maxminddb::Reader<Vec<u8>>>,
    tx: &AgentTx,
    cancel: tokio_util::sync::CancellationToken,
    owner_out: tokio_util::sync::CancellationToken,
    db_call_limit: StdDuration,
    ingest_gate: &IngestGate,
) {
    let mut interval = tokio::time::interval(StdDuration::from_secs(30));
    interval.tick().await; // skip first immediate tick
    loop {
        tokio::select! {
            _ = interval.tick() => {}
            _ = cancel.cancelled() => break,
        }
        // The database steps of a tick are bounded (`within_db_bound_on`, VEZHA-173 TL): a
        // database that swallows every statement left this loop, and with it the stream's
        // cleanup (`policy_task.await`: the agent stayed registered after it had left), waiting
        // for ever. Out of time the TICK ends (the connection is condemned, the fixed `Internal`
        // is logged once per connection by the helper), the stream and the loop go on.
        let stepped = within_db_bound_on(pool, db_call_limit, async {
            let db = match pool.get().await {
                Ok(g) => g,
                Err(e) => {
                    warn!(%server_id, ?e, "policy loop: db unavailable");
                    return Err(fixed(Code::Internal, "[0x000C0001] database unavailable"));
                }
            };
            // (the policy statement also reads the owner's standing: no second query per stream)
            // A geo check that cannot be made is NOT a failure of this step (VEZHA-161 TL
            // review): it comes back in `policy.geo_undecided` and the rest of the policy (the
            // owner gate, the licence, the collectors) is used as always.
            match resolve_server_policy(&db, server_id, client_ip, geoip).await {
                Ok(p) => Ok((db, p)),
                Err(e) => {
                    warn!(%server_id, ?e, "policy refresh failed");
                    Err(e)
                }
            }
        })
        .await;
        let Ok((db, mut policy)) = stepped else {
            continue;
        };
        // The owner gate (VEZHA-163) on a live stream: an owner who was blocked, deleted or
        // paused since the hello ends this stream at its next refresh (the agent reconnects and
        // its hello is refused until the owner is restored). Only a read that says the owner is
        // out ends it; a refresh that fails (above) keeps the stream, as it always did (a blip
        // of the database must not drop every connected agent: a NEW stream, which needs the
        // answer, fails closed in the hello). Nothing is sent or cached for an owner who is out.
        if !owner_gate(Some(policy.owner), "server", server_id) {
            owner_out.cancel();
            break;
        }

        // The geo step (VEZHA-161 TL review). Rules exist and the check cannot be made:
        //  * a cause that is the same at every tick (no GeoIP database, no usable address, an
        //    address the database does not know, IPv6 against an IPv4 database) ends the stream
        //    with the refusal a hello gets: the agent reconnects and is refused at its hello, one
        //    fixed status. A stream admitted while the owner had no rules must not stay
        //    unchecked for ever.
        //  * a transient cause (the rules could not be read, the lookup failed) keeps the last geo
        //    state of the stream for this tick; the rest of the tick runs.
        if let Some(undecided) = policy.geo_undecided {
            if let Some(held_back) = GEO_REFRESH_UNDECIDED_LOG.due(std::time::Instant::now()) {
                warn!(
                    reason = undecided.as_str(),
                    ends_the_stream = !undecided.is_transient(),
                    held_back,
                    "geo blocks are configured and the check of a live stream could not be made at the policy refresh. Logged at most once per interval"
                );
            }
            if !undecided.is_transient() {
                tokio::select! {
                    _ = hub.send_bounded(server_id, generation, tx, Err(undecided.status())) => {}
                    _ = cancel.cancelled() => {}
                }
                owner_out.cancel();
                break;
            }
            // the last geo state: a stream that was told GeoBlocked stays blocked
            if ingest_gate.dropping() == Some(crate::metrics::IngestDropReason::GeoBlocked) {
                policy.ingest_mode = 2;
                if !policy.ignore_reasons.contains(&3) {
                    policy.ignore_reasons.push(3);
                }
            }
        }

        // Cache license days for live-view injection
        // (bounded too; out of time the tick ends before anything is cached or sent).
        // VEZHA-1: the address of the live stream is pinned in the same bounded step, as a hello's
        // is (`ip_stick`: with `ip_stick_mode` on it follows the address, with it off it is
        // kept; a stream the policy above ignored for an address mismatch does not change it).
        // Only when the write can change something (F5: the policy statement just read the pin
        // and the mode) and the stream was not ignored for a geo block (F3). F6 / F8: the pin is
        // the LAST statement of the step and has a bound of its own (`PIN_REFRESH_BOUND`, inside
        // the step's): a row lock held on the server (an admin's long transaction) makes the pin
        // wait, and out of its own bound the tick goes on to send the PolicyUpdate instead of
        // ending with the step. (A third `within_db_bound_on` step after the send was tried and
        // is the one `policy_loop_bound_tests` forbids: it counts exactly two.)
        let pin_ip = client_ip.filter(|ip| {
            crate::ip_stick::pin_wanted(
                policy.ip_stick_mode,
                &policy.pinned_ip,
                *ip,
                &policy.ignore_reasons,
            )
        });
        let Ok(days) = within_db_bound_on(pool, db_call_limit, async {
            let days = compute_license_days(&db, server_id).await;
            if let Some(ip) = pin_ip {
                let bound = PIN_REFRESH_BOUND.min(db_call_limit / 2);
                if tokio::time::timeout(bound, write_pin(&db, server_id, ip))
                    .await
                    .is_err()
                    && let Some(held_back) = PIN_FAILED_LOG.due(std::time::Instant::now())
                {
                    warn!(%server_id, held_back, bound = ?bound, "the pin of a live stream's address did not finish within its bound: the policy update goes out without waiting for it. Logged at most once every 30 seconds");
                }
            }
            Ok(days)
        })
        .await
        else {
            continue;
        };
        hub.set_license_days(server_id, days).await;

        // Update cluster-level enabled collectors and push config if changed
        hub.set_cluster_collectors(server_id, policy.enabled_collectors.clone())
            .await;
        hub.push_collection_config(server_id).await;

        // VEZHA-160: the hub enforces the mode it tells (an Ignore stream is stored again at the
        // first refresh that says Active, on the same stream)
        ingest_gate.set(policy.ingest_mode, &policy.ignore_reasons);
        let update = grpc::PolicyUpdate {
            ingest_mode: policy.ingest_mode,
            ignore_reasons: policy.ignore_reasons,
            effective_license: policy.effective_license,
            license_expires_at: policy.license_expires_at,
            ip_mismatch_policy: policy.ip_mismatch_policy,
        };
        let msg = grpc::ServerToAgent {
            payload: Some(grpc::server_to_agent::Payload::PolicyUpdate(update)),
        };
        if !send_policy_update(hub, server_id, generation, tx, &cancel, msg).await {
            break;
        }
    }
}

/// The policy push of the policy loop to its own stream: `true` while the loop should go on.
/// (VEZHA-175: an evicted stream's channel may be full, an agent that stopped reading; the
/// stream's end cancels the loop and must not wait for room that never comes. VEZHA-200: the
/// wait is bounded as every other send to an agent, and its bound drops the stream.)
pub(crate) async fn send_policy_update(
    hub: &AgentHub,
    server_id: Uuid,
    generation: StreamGeneration,
    tx: &AgentTx,
    cancel: &tokio_util::sync::CancellationToken,
    msg: grpc::ServerToAgent,
) -> bool {
    tokio::select! {
        sent = hub.send_bounded(server_id, generation, tx, Ok(msg)) => sent.is_ok(),
        _ = cancel.cancelled() => false,
    }
}

/// Days from the database's today to the last day of the licence the server holds (the one the
/// handshake tells: `load_policy_facts` and `decide_policy`), -1 when it holds none (or the query fails). Since
/// VEZHA-162 the count goes through the same loader and the same resolver as the handshake, so
/// a paused, not-yet-active, deleted or unknown-level licence is no longer counted, and the
/// expiry is the winner's, not the nearest of all. The date is the database's `CURRENT_DATE`
/// of the same statement (VEZHA-180), so the count cannot disagree with the licence check by a
/// day when the database's time zone is not UTC.
pub(crate) async fn compute_license_days(db: &Client, server_id: Uuid) -> f64 {
    match load_licence_of_server(db, server_id).await {
        Ok(held) => held.days_for_metric(),
        Err(_) => -1.0,
    }
}

/// Writes the effective client address of an admitted hello or a live stream's refresh as the
/// server's pin (VEZHA-1, `ip_stick`): with `ip_stick_mode` on the address becomes the pinned
/// one, with it off it is pinned only while none is known. The caller has already decided that
/// a write is wanted (`ip_stick::pin_wanted`); the SQL stays the race-safe authority and says
/// what STANDS afterwards: the row it wrote, or, when it wrote nothing (another hello got there
/// first, the mode changed since the policy was read), a fresh read of the row. Best effort: a
/// failed statement is logged (bounded) and the next hello or refresh tries again (`None`).
async fn write_pin(
    db: &Client,
    server_id: Uuid,
    ip: IpAddr,
) -> Option<vezha_domain::ip_stick::PinState> {
    #[cfg(test)]
    note_pin_write_tried(server_id);
    let text = vezha_domain::ip_stick::pinned_text(ip);
    let outcome = async {
        let written = db
            .query_opt(crate::ip_stick::PIN_SQL, &[&server_id, &text])
            .await?;
        match written {
            Some(row) => Ok(Some(row)),
            None => {
                db.query_opt(crate::ip_stick::READ_PIN_SQL, &[&server_id])
                    .await
            }
        }
    }
    .await;
    match outcome {
        Ok(row) => row.map(|row| vezha_domain::ip_stick::PinState {
            pinned_ip: row.get("pinned_ip"),
            ip_stick_mode: row.get("ip_stick_mode"),
        }),
        Err(e) => {
            if let Some(held_back) = PIN_FAILED_LOG.due(std::time::Instant::now()) {
                warn!(%server_id, ?e, held_back, "the effective address of a server could not be pinned. Logged at most once every 30 seconds");
            }
            None
        }
    }
}

/// TEST ONLY (F5): how many times the pin statement was run for each server. The ids are unique
/// per test world, so a test reads the count of its own server whatever else runs.
#[cfg(test)]
static PIN_WRITES_TRIED: std::sync::OnceLock<Mutex<HashMap<Uuid, u32>>> =
    std::sync::OnceLock::new();

#[cfg(test)]
fn note_pin_write_tried(server_id: Uuid) {
    *PIN_WRITES_TRIED
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .entry(server_id)
        .or_default() += 1;
}

/// TEST ONLY (F5): see [`PIN_WRITES_TRIED`].
#[cfg(test)]
pub(crate) fn pin_writes_tried(server_id: Uuid) -> u32 {
    PIN_WRITES_TRIED
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&server_id)
        .copied()
        .unwrap_or(0)
}

/// The pin step of an ADMITTED hello: writes the address when that can change anything (F5) and
/// the policy did not ignore it for a geo block (F3), then decides the mode again against the
/// pin that stands (F7, [`redecide_after_pin`]). Split from `resolve_admission` so that a test
/// can run the two halves of a race in a fixed order.
pub(crate) async fn settle_hello_pin(
    db: &Client,
    server_id: Uuid,
    client_ip: Option<IpAddr>,
    policy: &mut ServerPolicy,
) {
    if let Some(ip) = client_ip
        && crate::ip_stick::pin_wanted(
            policy.ip_stick_mode,
            &policy.pinned_ip,
            ip,
            &policy.ignore_reasons,
        )
        && let Some(state) = write_pin(db, server_id, ip).await
    {
        redecide_after_pin(policy, &state, client_ip, server_id);
    }
}

/// F7 (VEZHA-1 TL review): the hello decided on the pin it READ; after the pin step it knows
/// what stands. When that is a pin of another address on a server that must stick (the first of
/// two racing hellos won it), this hello is told what the loser of that race would have been
/// told a moment later: Ignore with IP_MISMATCH and the pin that stands. Nothing changes for a
/// hello that already is a mismatch, or that fits what stands.
fn redecide_after_pin(
    policy: &mut ServerPolicy,
    state: &vezha_domain::ip_stick::PinState,
    client_ip: Option<IpAddr>,
    server_id: Uuid,
) {
    let already = policy
        .ignore_reasons
        .contains(&(grpc::IgnoreReason::IpMismatch as i32));
    if already || !vezha_domain::ip_stick::mismatch_after_pin(state, client_ip) {
        return;
    }
    policy.ingest_mode = 2;
    policy
        .ignore_reasons
        .push(grpc::IgnoreReason::IpMismatch as i32);
    policy.pinned_ip = state.pinned_ip.clone();
    note_ip_mismatch(server_id, &policy.effective_ip, &state.pinned_ip);
}

/// The bounded, PER SERVER warning about a stream ignored for its address (several servers
/// ignored at once are each named, F1).
fn note_ip_mismatch(server_id: Uuid, effective_ip: &str, pinned_ip: &str) {
    if let Some(held_back) = IP_MISMATCH_LOG.due(server_id, std::time::Instant::now()) {
        warn!(
            %server_id,
            effective_ip = %effective_ip,
            pinned_ip = %pinned_ip,
            held_back,
            "ip_stick_mode is off and the server is reached from an address other than the pinned one: its stream is ignored (IP_MISMATCH). Logged at most once every 10 seconds per server"
        );
    }
}

#[cfg(test)]
mod qa_g1b_target_tests;
