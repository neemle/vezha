//! Who an alert's notices are for and which channels a `channels_json` selects (VEZHA-132), moved out of
//! `alert_eval.rs`
//! unchanged apart from visibility (VEZHA-208 E-INC: that file is at the 2000-line size limit of the architecture
//! gate).
//! Pure: no database, no clock. The evaluator reads the recipient's rows and sends; this decides what may be used.
use super::AlertRuleGroup;
use uuid::Uuid;
use vezha_domain::alerting::EvaluatorRule;

/// Who a rule's or group's notifications are for (VEZHA-132): the creator, the member the rule
/// targets and the channel selection, with the id of the rule or group for the log lines.
pub(super) struct NotifyTo<'a> {
    pub(super) source: Uuid,
    /// The cluster of the incident: an explicit target must still belong to it.
    pub(super) cluster: Uuid,
    /// "rule" or "group", for the log lines.
    pub(super) what: &'static str,
    pub(super) creator: Uuid,
    pub(super) target: Option<Uuid>,
    pub(super) channels_json: Option<&'a str>,
}

impl<'a> NotifyTo<'a> {
    pub(super) fn rule(rule: &'a EvaluatorRule) -> Self {
        NotifyTo {
            source: rule.id,
            cluster: rule.cluster_id,
            what: "rule",
            creator: rule.user_id,
            target: rule.target_user_id,
            channels_json: rule.channels_json.as_deref(),
        }
    }

    /// A group has no target: it notifies its creator, through its own selection.
    pub(super) fn group(group: &'a AlertRuleGroup, cluster: Uuid) -> Self {
        NotifyTo {
            source: group.id,
            cluster,
            what: "group",
            creator: group.user_id,
            target: None,
            channels_json: group.channels_json.as_deref(),
        }
    }

    /// The target when the rule has one, else the creator.
    pub(super) fn recipient(&self) -> Uuid {
        self.target.unwrap_or(self.creator)
    }
}

/// What a `channels_json` asks for (VEZHA-132; the rules are in `TESTING.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ChannelSelection {
    /// No selection: every verified channel of the recipient.
    All,
    /// Distinct channel ids in the order listed, and how many entries were ignored (not a uuid,
    /// or past [`MAX_LISTED_CHANNELS`]).
    Listed {
        ids: Vec<Uuid>,
        invalid_entries: usize,
    },
    /// Cannot be a list of channel ids (malformed, not an array, a non-string element, no uuid at
    /// all). Acts as [`ChannelSelection::All`], counted and logged: it still reaches only the
    /// recipient's own verified channels.
    Unusable,
}

/// The most channel ids of one selection that are looked up; the rest count as ignored entries.
/// A user holds a handful of channels, so this is a cap on a hostile value, not a policy.
pub(super) const MAX_LISTED_CHANNELS: usize = 256;

/// The longest `channels_json` text that is parsed at all (bytes). 256 quoted uuids with
/// separators are about 10 KB; the routes store the text unchecked, so a longer value is not
/// parsed (it would be built into a tree first) and is [`ChannelSelection::Unusable`].
pub(super) const MAX_SELECTION_BYTES: usize = 64 * 1024;

pub(super) fn parse_channel_selection(raw: Option<&str>) -> ChannelSelection {
    let Some(raw) = raw.map(str::trim).filter(|text| !text.is_empty()) else {
        return ChannelSelection::All;
    };
    if raw.len() > MAX_SELECTION_BYTES {
        return ChannelSelection::Unusable;
    }
    let list = match serde_json::from_str::<serde_json::Value>(raw) {
        Ok(serde_json::Value::Null) => return ChannelSelection::All,
        Ok(serde_json::Value::Array(list)) => list,
        _ => return ChannelSelection::Unusable,
    };
    if list.is_empty() {
        return ChannelSelection::All;
    }
    let mut ids: Vec<Uuid> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut invalid_entries = 0;
    for entry in &list {
        let Some(text) = entry.as_str() else {
            return ChannelSelection::Unusable;
        };
        match Uuid::parse_str(text.trim()) {
            Ok(id) if seen.contains(&id) => {}
            Ok(id) if ids.len() < MAX_LISTED_CHANNELS => {
                seen.insert(id);
                ids.push(id);
            }
            _ => invalid_entries += 1,
        }
    }
    if ids.is_empty() {
        ChannelSelection::Unusable
    } else {
        ChannelSelection::Listed {
            ids,
            invalid_entries,
        }
    }
}

/// A notification channel as the dispatcher reads it. `config_json` (the address) is only ever
/// read for the recipient's own rows.
#[derive(Debug, Clone)]
pub(super) struct ChannelRow {
    pub(super) id: Uuid,
    pub(super) owner: Uuid,
    pub(super) verified: bool,
    pub(super) kind: String,
    pub(super) config_json: Option<String>,
}

/// What a dispatch did not use, and why (no addresses, only counts).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct DispatchSkips {
    /// Listed ids of no channel.
    pub(super) unknown: usize,
    /// Listed ids of a channel that belongs to someone else than the recipient.
    pub(super) foreign: usize,
    /// Listed ids of an unverified channel of the recipient.
    pub(super) unverified: usize,
    /// Entries of the list that were not channel ids.
    pub(super) invalid_entries: usize,
    /// The whole value could not be a list of channel ids.
    pub(super) invalid_selection: bool,
    /// The rule's target is no longer a member of the cluster: nothing is read or sent.
    pub(super) non_member: bool,
}

/// Process-wide totals of what the dispatcher skipped, for the log line and the tests.
pub(crate) struct DispatchCounters {
    pub(crate) unknown: std::sync::atomic::AtomicU64,
    pub(crate) foreign: std::sync::atomic::AtomicU64,
    pub(crate) unverified: std::sync::atomic::AtomicU64,
    pub(crate) invalid_entries: std::sync::atomic::AtomicU64,
    pub(crate) invalid_selection: std::sync::atomic::AtomicU64,
    /// Dispatches refused because the rule's target is not a member of the cluster any more.
    pub(crate) non_member: std::sync::atomic::AtomicU64,
    /// Dispatches that ended with no channel to use.
    pub(crate) no_channel: std::sync::atomic::AtomicU64,
}

pub(crate) static DISPATCH_SKIPS: DispatchCounters = DispatchCounters {
    unknown: std::sync::atomic::AtomicU64::new(0),
    foreign: std::sync::atomic::AtomicU64::new(0),
    unverified: std::sync::atomic::AtomicU64::new(0),
    invalid_entries: std::sync::atomic::AtomicU64::new(0),
    invalid_selection: std::sync::atomic::AtomicU64::new(0),
    non_member: std::sync::atomic::AtomicU64::new(0),
    no_channel: std::sync::atomic::AtomicU64::new(0),
};

impl DispatchCounters {
    pub(super) fn add(&self, skips: &DispatchSkips, no_channel: bool) {
        use std::sync::atomic::Ordering::Relaxed;
        self.unknown.fetch_add(skips.unknown as u64, Relaxed);
        self.foreign.fetch_add(skips.foreign as u64, Relaxed);
        self.unverified.fetch_add(skips.unverified as u64, Relaxed);
        self.invalid_entries
            .fetch_add(skips.invalid_entries as u64, Relaxed);
        self.invalid_selection
            .fetch_add(u64::from(skips.invalid_selection), Relaxed);
        self.non_member
            .fetch_add(u64::from(skips.non_member), Relaxed);
        self.no_channel.fetch_add(u64::from(no_channel), Relaxed);
    }

    pub(super) fn total(&self) -> u64 {
        use std::sync::atomic::Ordering::Relaxed;
        self.unknown.load(Relaxed)
            + self.foreign.load(Relaxed)
            + self.unverified.load(Relaxed)
            + self.invalid_entries.load(Relaxed)
            + self.invalid_selection.load(Relaxed)
            + self.non_member.load(Relaxed)
            + self.no_channel.load(Relaxed)
    }
}

/// The channels a dispatch may use, and what it skipped (pure; VEZHA-132).
///
/// `rows` holds the recipient's channels and the rows of the listed ids, whoever owns them.
/// A channel is used only when the recipient owns it and it is verified: an id listed for a
/// channel of someone else is `foreign` and never used, whatever the selection says. A selection
/// never falls back to other channels of the recipient: a list that matches nothing uses
/// nothing (only `All`, and `Unusable`, which is not a selection, give the full set).
pub(super) fn resolve_recipient_channels<'a>(
    recipient: Uuid,
    selection: &ChannelSelection,
    rows: &'a [ChannelRow],
) -> (Vec<&'a ChannelRow>, DispatchSkips) {
    let mut skips = DispatchSkips::default();
    let used = match selection {
        ChannelSelection::All | ChannelSelection::Unusable => {
            skips.invalid_selection = matches!(selection, ChannelSelection::Unusable);
            rows.iter()
                .filter(|row| row.owner == recipient && row.verified)
                .collect()
        }
        ChannelSelection::Listed {
            ids,
            invalid_entries,
        } => {
            skips.invalid_entries = *invalid_entries;
            let mut used = Vec::new();
            for id in ids {
                match rows.iter().find(|row| row.id == *id) {
                    None => skips.unknown += 1,
                    Some(row) if row.owner != recipient => skips.foreign += 1,
                    Some(row) if !row.verified => skips.unverified += 1,
                    Some(row) => used.push(row),
                }
            }
            used
        }
    };
    (used, skips)
}
