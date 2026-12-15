//! The policy rules of the agent ingress (VEZHA-34 D2): what a server's stream is told at its hello and at every 30 s
//! refresh (`grpc_modes::resolve_server_policy`), the geo check behind it, and the licence-days metric
//! (`grpc_modes::compute_license_days`). Pure: the backend LOADS the facts (SQL, the GeoIP lookup, the owner's
//! standing) and this module DECIDES; nothing here reads a clock, a database or a file.
//!
//! Time does not enter as an argument because none of these rules judges by the application's clock: a licence is
//! judged by the DATABASE's own `CURRENT_DATE`, read in the statement that loads the assignments (VEZHA-180), and
//! that date travels in the facts (`LicenceFacts::judged_on`). The rule stays in SQL (the statement text is the
//! backend's, byte for byte); this module only compares the dates it is given.
//!
//! The wire values (`IngestMode`, `IgnoreReason`, `IpMismatchPolicy` of the proto) are the backend's: here the
//! decisions are plain enums, and `grpc_modes` maps each one to its number.

use crate::datetime::{self, Day};
use crate::licence_resolver::{
    Assignment, EffectiveLicence, nearest_expiry, resolve_effective_licence, unknown_level_count,
};

// -- the licence a server holds ------------------------------------------------------------------

/// The assignments of a server, as ONE statement read them, and the database's own `CURRENT_DATE` of that statement
/// (VEZHA-180): everything `decide_licence` judges by.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LicenceFacts {
    /// The database's today (the date the licence is judged by).
    pub judged_on: Day,
    /// Every assignment of the server, newest activation first (the statement's order).
    pub assignments: Vec<Assignment>,
}

/// The licence a server holds today, as the ONE judgement every licence answer uses (VEZHA-162):
/// the handshake and the 30 s refresh (`decide_policy`), the licence-days metrics
/// (`LicenceOfServer::days_for_metric`, the alert evaluator's `license.days_until_expiry`) and the HTTP
/// side's effective level (`try_effective_license_level`: the displayed level and the Total
/// gate). All the assignments of the server come in one statement, in a deterministic order,
/// together with the database's own `CURRENT_DATE` (VEZHA-180).
pub struct LicenceOfServer {
    /// The database's today (the date the licence was judged by); `None` when the server has no
    /// assignment at all.
    pub judged_on: Option<Day>,
    pub licence: Option<EffectiveLicence>,
    /// The nearest last day among the licences that count (see `nearest_expiry`).
    pub nearest_end: Option<Day>,
    /// Assignments that would licence but for a level nobody knows (see `unknown_level_count`).
    pub unknown_levels: usize,
}

impl LicenceOfServer {
    /// The server holds nothing: it has no assignment (or none was read).
    pub fn none() -> LicenceOfServer {
        LicenceOfServer {
            judged_on: None,
            nearest_end: None,
            licence: None,
            unknown_levels: 0,
        }
    }

    /// Days to the nearest last day among the licences that count, `-1` when none (the
    /// licence-days metrics: as before VEZHA-162 the nearest end counts, not the winner's, but
    /// only licences that licence the server today are counted).
    pub fn days_for_metric(&self) -> f64 {
        match (self.judged_on, self.nearest_end) {
            (Some(db_date), Some(end)) => datetime::days_between(end, db_date) as f64,
            _ => -1.0,
        }
    }
}

/// The licence a server holds, judged by `resolve_effective_licence` (paused, not-yet-active and expired licences do
/// not licence, the highest level wins, an unknown level licenses nothing: VEZHA-162). `None` facts (no assignment,
/// or the licence was not read for an owner who may not run agents) hold nothing.
pub fn decide_licence(facts: Option<&LicenceFacts>) -> LicenceOfServer {
    let Some(facts) = facts else {
        return LicenceOfServer::none();
    };
    LicenceOfServer {
        judged_on: Some(facts.judged_on),
        licence: resolve_effective_licence(&facts.assignments, facts.judged_on),
        nearest_end: nearest_expiry(&facts.assignments, facts.judged_on),
        unknown_levels: unknown_level_count(&facts.assignments, facts.judged_on),
    }
}

// -- the geo check -------------------------------------------------------------------------------

/// Why a geo check could not be made. Server log only (`as_str`); never sent to the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GeoUndecided {
    /// A block table could not be read, so it is not known whether any rule applies.
    RulesUnreadable,
    /// Rules apply and no GeoIP database is loaded.
    NoDatabase,
    /// Rules apply and no client address could be resolved.
    NoAddress,
    /// Rules apply and the database has no record for the address.
    AddressNotFound,
    /// Rules apply and the address is IPv6 while the database is IPv4-only: it cannot be asked.
    Ipv6AgainstIpv4Database,
    /// Rules apply and the lookup itself failed or answered unreadably.
    LookupFailed,
}

impl GeoUndecided {
    pub fn as_str(self) -> &'static str {
        match self {
            GeoUndecided::RulesUnreadable => "block-tables-unreadable",
            GeoUndecided::NoDatabase => "no-geoip-database",
            GeoUndecided::NoAddress => "no-client-address",
            GeoUndecided::AddressNotFound => "address-not-found",
            GeoUndecided::Ipv6AgainstIpv4Database => "ipv6-against-ipv4-database",
            GeoUndecided::LookupFailed => "lookup-failed",
        }
    }

    /// True for a cause that may be gone at the next refresh (the rules could not be read for the
    /// moment, the lookup failed): a LIVE stream keeps its last geo state for that tick. The other
    /// causes are the same at every tick (no database, no usable address, an address the database
    /// does not know, IPv6 against an IPv4 database): a live stream that meets one while rules
    /// exist ends with the refusal a hello gets (VEZHA-161 TL review).
    pub fn is_transient(self) -> bool {
        matches!(
            self,
            GeoUndecided::RulesUnreadable | GeoUndecided::LookupFailed
        )
    }
}

/// One block rule that applies to an owner's hello: `level` is `Continent`, `Country`, `Subdivision` or `City`
/// (any other text matches nothing), `code` is compared exactly as typed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GeoRule {
    pub level: String,
    pub code: String,
}

/// What the GeoIP database knows of an address: the codes the rules are compared with.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GeoPlace {
    /// The continent code (`EU`).
    pub continent: Option<String>,
    /// The ISO code of the country (`DE`).
    pub country: Option<String>,
    /// The ISO code of the FIRST subdivision (`BY`).
    pub subdivision: Option<String>,
    /// The English name of the city (`Munich`).
    pub city: Option<String>,
}

/// What the lookup of the client address said. Asked only when rules apply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GeoLookup {
    /// No GeoIP database is loaded.
    NoDatabase,
    /// No client address could be resolved.
    NoAddress,
    /// The address is IPv6 and the database is IPv4-only: it cannot be asked.
    Ipv6AgainstIpv4Database,
    /// The lookup failed or answered unreadably.
    LookupFailed,
    /// The database has no record for the address.
    NotFound,
    Found(GeoPlace),
}

/// The facts of one geo check: the rules of the owner and the global rules the ingress enforces, and what the
/// address lookup said (see `GeoLookup`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GeoRuleSet {
    /// A block table could not be read.
    Unreadable,
    /// No owner block and no global block the ingress enforces: nothing is blocked and neither the address nor the
    /// GeoIP database is needed.
    NoRules,
    Rules {
        rules: Vec<GeoRule>,
        lookup: GeoLookup,
    },
}

/// The answer of the geo check of a hello (VEZHA-161), FAIL CLOSED.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GeoDecision {
    /// Allowed (also when no rule applies).
    Allowed,
    /// A rule matches: the server is told to ignore the stream (ingest mode Ignore, reason GeoBlocked).
    Blocked,
    /// The check cannot be made.
    Undecided(GeoUndecided),
}

/// The geo check of a hello (VEZHA-161), FAIL CLOSED.
///
/// * The rules come first. With none (no owner block, no global block the ingress enforces)
///   nothing is blocked and neither the address nor the GeoIP database is needed: an empty
///   configuration works with no database at all.
/// * With rules, the check needs the address and an answer of the GeoIP database for it. Whatever is missing leaves
///   the check undecided: no database, no address, no record for the address, an IPv6 address the
///   (IPv4-only) database cannot be asked about.
/// * A blocked address is not refused: the server is told to ignore the stream.
pub fn decide_geo(set: &GeoRuleSet) -> GeoDecision {
    match set {
        GeoRuleSet::Unreadable => GeoDecision::Undecided(GeoUndecided::RulesUnreadable),
        GeoRuleSet::NoRules => GeoDecision::Allowed,
        GeoRuleSet::Rules { rules, lookup } => match lookup {
            GeoLookup::NoDatabase => GeoDecision::Undecided(GeoUndecided::NoDatabase),
            GeoLookup::NoAddress => GeoDecision::Undecided(GeoUndecided::NoAddress),
            GeoLookup::Ipv6AgainstIpv4Database => {
                GeoDecision::Undecided(GeoUndecided::Ipv6AgainstIpv4Database)
            }
            GeoLookup::LookupFailed => GeoDecision::Undecided(GeoUndecided::LookupFailed),
            GeoLookup::NotFound => GeoDecision::Undecided(GeoUndecided::AddressNotFound),
            GeoLookup::Found(place) => {
                if rules
                    .iter()
                    .any(|rule| matches_geo(&rule.level, &rule.code, place))
                {
                    GeoDecision::Blocked
                } else {
                    GeoDecision::Allowed
                }
            }
        },
    }
}

pub fn matches_geo(level: &str, code: &str, place: &GeoPlace) -> bool {
    match level {
        "Continent" => place.continent.as_deref().is_some_and(|c| c == code),
        "Country" => place.country.as_deref().is_some_and(|c| c == code),
        "Subdivision" => place.subdivision.as_deref().is_some_and(|c| c == code),
        "City" => place.city.as_deref().is_some_and(|c| c == code),
        _ => false,
    }
}

// -- the owner's IP mismatch policy ---------------------------------------------------------------

/// What the agent is told to do when it is reached from an address other than the one the owner expects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpMismatchPolicy {
    Reject,
    Ignore,
    Allow,
}

/// The owner's policy from `app_users.ip_mismatch_policy` as read (`None`: the owner has no account row; a read that FAILED never reaches
/// this function, since VEZHA-29 S-RAW-7 it is the hello's fixed database failure, not "no policy"): `Allow` unless the text says
/// `Reject` or `Ignore`.
pub fn decide_ip_mismatch_policy(stored: Option<&str>) -> IpMismatchPolicy {
    let Some(policy) = stored else {
        return IpMismatchPolicy::Allow;
    };
    match policy {
        "Reject" => IpMismatchPolicy::Reject,
        "Ignore" => IpMismatchPolicy::Ignore,
        "Allow" => IpMismatchPolicy::Allow,
        _ => IpMismatchPolicy::Allow,
    }
}

// -- the policy of a server ------------------------------------------------------------------------

/// How a stream is told to treat telemetry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IngestMode {
    /// Telemetry accepted (stored and live view).
    Active,
    /// Telemetry dropped, events still accepted.
    Ignore,
}

/// Why the mode is Ignore, in the order the reasons are added.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IgnoreReason {
    LicenseExpired,
    PlatformPaused,
    GeoBlocked,
    IpMismatch,
}

/// Everything `decide_policy` judges (what `grpc_modes::load_policy_facts` reads).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyFacts {
    /// `servers.platform_paused`.
    pub platform_paused: bool,
    /// `servers.ingest_mode`, the text as stored (`Ignore` ignores the stream; anything else does not).
    pub stored_ingest_mode: String,
    /// The licence facts, `None` when the server has no assignment OR the licence was not read: it is read only for an
    /// owner who may run agents (VEZHA-163 + VEZHA-162), so for an owner who is out no query is made and the server
    /// holds nothing.
    pub licence: Option<LicenceFacts>,
    pub geo: GeoRuleSet,
    /// Whether the server must stick to its pinned address (`ip_stick_mode` off) and is now reached from another one
    /// (`ip_stick::is_mismatch`, VEZHA-1; it stays in the backend because it is typed over `std::net::IpAddr`).
    pub ip_mismatch: bool,
    /// `app_users.ip_mismatch_policy` of the owner as read.
    pub ip_mismatch_policy: Option<String>,
}

/// The policy of a server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyDecision {
    pub ingest_mode: IngestMode,
    pub ignore_reasons: Vec<IgnoreReason>,
    /// The licence the Welcome and the policy refresh tell the agent, `None` when the server holds none.
    pub licence: Option<EffectiveLicence>,
    /// Assignments that would licence but for a level nobody knows (the backend logs it once per owner).
    pub unknown_licence_levels: usize,
    /// A geo check that cannot be made does NOT fail the policy: it is reported here and the rest is complete.
    pub geo: GeoDecision,
    pub ip_mismatch_policy: IpMismatchPolicy,
}

/// Why the agent of a server is told to ignore its telemetry, as the HTTP side can tell it WITHOUT the
/// request-time facts (the geo rules and the address check need the connection of the agent): the four
/// reasons that are properties of the server or of its owner. VEZHA-208 E-UX1: a server that holds no licence is online and
/// its row says `Active`, yet its agent is told `Ignore` and sends nothing, so the list has to say it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IngestBlock {
    /// The owner of the cluster is blocked, deleted or paused by the platform (`OwnerState::may_run_agents`
    /// is false): the hello of the agent is refused before any policy is told, so nothing is ingested whatever
    /// the licence says (VEZHA-208 E-UX2, F-6: the list drew a green "Ingesting" for such a server).
    OwnerBlocked,
    /// The licence lookup FAILED and nothing else blocks the server: whether it ingests is not known (E-UX2,
    /// F-11: a green "Ingesting" would claim it is).
    LicenceUnknown,
    /// The server holds no licence that counts (`IgnoreReason::LicenseExpired` on the wire).
    LicenceRequired,
    /// The platform paused the server (`IgnoreReason::PlatformPaused`).
    PlatformPaused,
    /// Only the server row's own `ingest_mode = Ignore` ignores it (no reason on the wire).
    IgnoreMode,
}

impl IngestBlock {
    /// The one spelling of the JSON field `ingestBlockedReason` of a server.
    pub fn wire(self) -> &'static str {
        match self {
            IngestBlock::OwnerBlocked => "ownerBlocked",
            IngestBlock::LicenceUnknown => "licenceUnknown",
            IngestBlock::LicenceRequired => "licenceRequired",
            IngestBlock::PlatformPaused => "platformPaused",
            IngestBlock::IgnoreMode => "ignoreMode",
        }
    }
}

/// What keeps a server from ingesting: first the owner's standing (an owner who may not run agents has the hello
/// of every agent of the cluster refused, before the policy is asked: `owner_may_run_agents` is
/// `OwnerState::may_run_agents`, `None` when it could not be read: nothing is claimed then), then, in the order of
/// [`decide_policy`], no licence, the pause, and the row's own Ignore, which only counts when no reason did.
/// `holds_licence` is `Some(true)` when the licence
/// lookup found a licence that counts, `Some(false)` when it found none and `None` when the lookup FAILED
/// (VEZHA-214: that is not "no licence": no licence is claimed then; since E-UX2 the answer is `LicenceUnknown`
/// unless another fact already decides). `None` is returned for a server that ingests as far as the facts say.
pub fn ingest_block(
    owner_may_run_agents: Option<bool>,
    holds_licence: Option<bool>,
    platform_paused: bool,
    stored_ingest_mode: &str,
) -> Option<IngestBlock> {
    if owner_may_run_agents == Some(false) {
        return Some(IngestBlock::OwnerBlocked);
    }
    if holds_licence == Some(false) {
        return Some(IngestBlock::LicenceRequired);
    }
    if platform_paused {
        return Some(IngestBlock::PlatformPaused);
    }
    if stored_ingest_mode == "Ignore" {
        return Some(IngestBlock::IgnoreMode);
    }
    // E-UX2 (F-11): a licence lookup that failed is not drawn as "ingesting" either: the page is told
    // that it does not know (it is not "no licence": VEZHA-214)
    if holds_licence.is_none() {
        return Some(IngestBlock::LicenceUnknown);
    }
    None
}

/// The policy of a server. Reasons are added in this order: no licence, paused by the platform, geo blocked, address
/// mismatch; the server row's own `Ignore` only sets the mode (and only when no reason did).
pub fn decide_policy(facts: &PolicyFacts) -> PolicyDecision {
    let held = decide_licence(facts.licence.as_ref());
    let mut mode = IngestMode::Active;
    let mut reasons: Vec<IgnoreReason> = Vec::new();

    if held.licence.is_none() {
        mode = IngestMode::Ignore;
        reasons.push(IgnoreReason::LicenseExpired);
    }

    if facts.platform_paused {
        mode = IngestMode::Ignore;
        reasons.push(IgnoreReason::PlatformPaused);
    }

    if facts.stored_ingest_mode == "Ignore" && mode == IngestMode::Active {
        mode = IngestMode::Ignore;
    }

    let geo = decide_geo(&facts.geo);
    if geo == GeoDecision::Blocked {
        mode = IngestMode::Ignore;
        reasons.push(IgnoreReason::GeoBlocked);
    }

    // VEZHA-1: a server that must stick to its address and is now reached from another one is ignored, with the
    // reason the proto has for it. The licence is not read or changed here: the server keeps it, only its stream is
    // held back.
    if facts.ip_mismatch {
        mode = IngestMode::Ignore;
        reasons.push(IgnoreReason::IpMismatch);
    }

    PolicyDecision {
        ingest_mode: mode,
        ignore_reasons: reasons,
        licence: held.licence,
        unknown_licence_levels: held.unknown_levels,
        geo,
        ip_mismatch_policy: decide_ip_mismatch_policy(facts.ip_mismatch_policy.as_deref()),
    }
}
