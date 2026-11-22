//! The effective licence of a server, decided in one place (VEZHA-162).
//!
//! The agent handshake (`grpc_modes::resolve_license`, called for the Welcome and for every
//! 30 s policy refresh) loads every licence assignment of the server and hands them to
//! [`resolve_effective_licence`], which is PURE: no database, no clock. The caller passes the
//! date to judge by, and the handshake passes the database's own `CURRENT_DATE`, read in the
//! same statement as the assignments (VEZHA-180), so a database zone that is not UTC cannot
//! make the two disagree about the day.
//!
//! The rules, for one assignment to licence the server at `now`:
//!
//! * the licence is not paused by an admin (`paused_at` set), not deleted (`deleted_at` set)
//!   and still `is_active` (a cancel clears it);
//! * the assignment is not deactivated (`deactivated_at` set);
//! * the assignment has begun: `activates_at <= now` (an assignment scheduled for the future is
//!   not yet active; the day it activates it is);
//! * the licence's own dates cover `now`: `start_date <= now <= end_date` (a licence that ends
//!   today is still valid: no grace day, no cut-off hour);
//! * the level is one the platform knows ([`parse_level_text`]): `360` or `Level360`, `720` or
//!   `Level720`, `Total` (both spellings of a level are the same level: the HTTP routes store
//!   both), and `Free`, which entitles to nothing. A level it does not know (the text is never
//!   looked at beyond that) licenses NOTHING: such an assignment is left out, so it can neither
//!   win nor lend its expiry to anything.
//!
//! Among the assignments that pass, the HIGHEST level wins (360 < 720 < Total), not the most
//! recently activated row; two of the same level: the one that ends LAST. The expiry that goes
//! to the agent is the winning assignment's own end date. No assignment passes: `None`, which
//! the handshake tells the agent as the unlicensed state (`effective_license` unspecified, no
//! expiry, ingest mode Ignore with the reason LicenseExpired: what the agent stops on, it
//! reads only the ingest mode).
//!
//! The result does not depend on the order of `assignments`.

use crate::datetime::Day;

/// A licence level the ingress knows, in the ORDER of the proto's `LicenseLevel`: a higher one
/// wins. The numbers are the proto's (`LICENSE_LEVEL_360 = 1`, `_720 = 2`, `_TOTAL = 3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Level {
    L360 = 1,
    L720 = 2,
    Total = 3,
}

impl Level {
    /// The level a `licenses.level` text names, or `None` for any other text and for `Free`
    /// (which names no entitlement). `Level360` and `Level720` are the same levels as `360` and
    /// `720` (see [`parse_level_text`]).
    pub(crate) fn parse(text: &str) -> Option<Level> {
        parse_level_text(text).and_then(|t| t.entitlement)
    }

    /// The proto's `LicenseLevel` number.
    pub(crate) fn proto(self) -> i32 {
        self as i32
    }

    /// The one spelling the rest of the platform shows and compares (`effectiveLicenseLevel`,
    /// the UI, BUG-002): `360`, `720`, `Total`.
    pub(crate) fn canonical(self) -> &'static str {
        match self {
            Level::L360 => "360",
            Level::L720 => "720",
            Level::Total => "Total",
        }
    }
}

/// What a `licenses.level` text means (VEZHA-162).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LevelText {
    /// The level it entitles to; `None` for `Free`, which entitles to nothing.
    pub(crate) entitlement: Option<Level>,
    /// Whether the admin API (`POST /api/platform-admin/licenses`, the user licence level)
    /// accepts the text. That route has always taken `Total`, `Level360`, `Level720` and `Free`;
    /// the bare `360` and `720` (what the server-issue route and the UI store, and what the
    /// ingress has always read) are not in its set, and widening it is a contract change.
    pub(crate) admin_api: bool,
}

/// The ONE parser of a licence level text, shared by the HTTP validator
/// (`is_valid_license_level`) and the resolver, so that a spelling one side accepts is never a
/// level the other side has not heard of. Both spellings of the two lower levels exist in the
/// data: `create_license` validates and stores `Level360` / `Level720` while the server-issue
/// route (which validates nothing) and the UI store `360` / `720`; the platform spec (UC-024,
/// BUG-002) names the bare form as the resolver's. `None` for any other text, which is exact:
/// no trimming and no case folding.
pub(crate) fn parse_level_text(text: &str) -> Option<LevelText> {
    let (entitlement, admin_api) = match text {
        "360" => (Some(Level::L360), false),
        "720" => (Some(Level::L720), false),
        "Total" => (Some(Level::Total), true),
        "Level360" => (Some(Level::L360), true),
        "Level720" => (Some(Level::L720), true),
        "Free" => (None, true),
        _ => return None,
    };
    Some(LevelText {
        entitlement,
        admin_api,
    })
}

/// One licence assignment of a server with the facts of its licence, as the database holds them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Assignment {
    /// `licenses.level`, unparsed.
    pub(crate) level: String,
    /// `licenses.start_date` and `licenses.end_date` (the last valid day).
    pub(crate) start_date: Day,
    pub(crate) end_date: Day,
    /// `licenses.is_active` (a cancel clears it).
    pub(crate) is_active: bool,
    /// `licenses.paused_at IS NOT NULL`: an admin paused the licence.
    pub(crate) paused: bool,
    /// `licenses.deleted_at IS NOT NULL`.
    pub(crate) deleted: bool,
    /// `server_license_assignments.activates_at`.
    pub(crate) activates_at: Day,
    /// `server_license_assignments.deactivated_at IS NOT NULL`.
    pub(crate) deactivated: bool,
}

/// What the agent is told it is licensed for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EffectiveLicence {
    pub(crate) level: Level,
    /// The last valid day of the winning assignment's licence.
    pub(crate) expires_on: Day,
}

/// Whether `a` licenses its server on `now`, apart from the level: every rule above but the last.
fn in_force(a: &Assignment, now: Day) -> bool {
    a.is_active
        && !a.paused
        && !a.deleted
        && !a.deactivated
        && a.activates_at <= now
        && a.start_date <= now
        && a.end_date >= now
}

/// The index of the assignment a licence LIST shows as a server's active one on `now` (the
/// platform-admin server list, VEZHA-100): the FIRST of `assignments`, in the caller's order
/// (newest activation first), that is in force. "In force" is [`in_force`], the predicate
/// of the entitlement check above: an assignment that has not begun, a licence that has not
/// started or has ended, a paused, deleted, cancelled or deactivated one is never listed as
/// active. Unlike [`resolve_effective_licence`] it looks at no level (a `Free` licence or a
/// level text nobody knows that is in force is listed as it always was) and it keeps the
/// newest-activation order of the list instead of ranking levels.
pub(crate) fn first_in_force(assignments: &[Assignment], now: Day) -> Option<usize> {
    assignments.iter().position(|a| in_force(a, now))
}

/// The licence a server holds on `now`, or `None` when it holds none (see the module rules).
pub(crate) fn resolve_effective_licence(
    assignments: &[Assignment],
    now: Day,
) -> Option<EffectiveLicence> {
    assignments
        .iter()
        .filter(|a| in_force(a, now))
        .filter_map(|a| {
            Level::parse(&a.level).map(|level| EffectiveLicence {
                level,
                expires_on: a.end_date,
            })
        })
        // the highest level, then the latest end: both orders are total on this pair
        .max_by_key(|l| (l.level, l.expires_on))
}

/// The nearest last-valid day among the assignments that licence the server on `now` (known
/// level that entitles to something, see [`resolve_effective_licence`]'s rules), `None` when
/// none does. This is what the licence-days METRICS count to (`days until the nearest licence
/// ends`, as before this ticket: a lower level that ends sooner than the winner still counts
/// there); it differs from the winner's expiry that the Welcome tells only when licences of
/// several levels overlap. Whether the metric should follow the winner is an owner decision.
pub(crate) fn nearest_expiry(assignments: &[Assignment], now: Day) -> Option<Day> {
    assignments
        .iter()
        .filter(|a| in_force(a, now) && Level::parse(&a.level).is_some())
        .map(|a| a.end_date)
        .min()
}

/// How many assignments would licence the server on `now` but for a level that is not one the
/// platform knows (`Free` is known: it simply entitles to nothing). The handshake logs it
/// (never the level text) so that such a row is not silent.
pub(crate) fn unknown_level_count(assignments: &[Assignment], now: Day) -> usize {
    assignments
        .iter()
        .filter(|a| in_force(a, now) && parse_level_text(&a.level).is_none())
        .count()
}
