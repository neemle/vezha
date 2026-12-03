//! The `snmp` source (VEZHA-208 S4b): a declarative collector that reads a device over SNMP v2c, read
//! only, and maps what it reads into metric points.
//!
//! One run: the rate limit (a run that starts sooner than 80% of the minimum interval after the last
//! is not sent: `rate_limited`), the community read from its mode-checked file, ONE socket to the
//! operator's address, the scalars in GET requests, each table in GETBULK walks, the points under the
//! engine's emitter (so the series budget, the label caps and the non-finite filter apply), counters
//! turned into rates by the tracker. Errors are classes of a fixed vocabulary (`timeout`, `limit`,
//! `walk_loop`, `auth_mode`, ...), never the text of the device and never the community. A failure
//! stops the run at once only when more requests would be pointless or unsafe (`timeout`, `io`,
//! `limit`, a flood); a table that loops or is refused does not stop the scalars or the other tables.
//!
//! The minimum interval is per COLLECTOR (a binding keeps its own clock): two instances that name one
//! device are not coordinated, which is the operator's to arrange; the loader does not look across
//! tables.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::config::{parse_target, read_community, Community};
use super::counter::CounterTracker;
use super::expr::{
    parse_expr, MetricExpr, Target, DEFAULT_MAX_REPETITIONS, DEFAULT_MAX_ROWS, DEFAULT_MAX_VARBINDS,
};
use super::message::Value;
use super::oid::Oid;
use super::transport::{OsIds, Session, SnmpError, UdpSession};
use super::walk::{get_scalars, walk_table, Budget, Rows};
use crate::adapters::declarative::binding::Plan;
use crate::adapters::declarative::definition::{MetricKind, SourceDef};
use crate::adapters::declarative::emit::{series_key, Emitter};
use crate::adapters::declarative::sources::{Source, SourceError};

const DEADLINE_MARGIN: Duration = Duration::from_millis(250);
const MIN_DEADLINE: Duration = Duration::from_millis(500);

/// How a session to a target is opened: a socket in production, an in-memory MIB in a test.
pub type Opener = Box<
    dyn Fn(SocketAddr, Community, Duration) -> Result<Box<dyn Session>, SnmpError> + Send + Sync,
>;

fn udp_opener() -> Opener {
    Box::new(|peer, community, total| {
        let session = UdpSession::open(peer, community, total, Box::new(OsIds))?;
        Ok(Box::new(session) as Box<dyn Session>)
    })
}

struct ScalarMetric {
    name: String,
    kind: MetricKind,
    expr: MetricExpr,
    oid: Oid,
}

struct TableMetric {
    name: String,
    kind: MetricKind,
    expr: MetricExpr,
    column: usize,
}

struct TablePlan {
    index_label: String,
    name_label: Option<String>,
    columns: Vec<Oid>,
    name_column: Option<usize>,
    metrics: Vec<TableMetric>,
}

struct State {
    last_attempt: Option<Instant>,
    tracker: CounterTracker,
}

pub struct SnmpSource {
    target: SocketAddr,
    community_file: String,
    min_interval: Duration,
    timeout: Duration,
    max_repetitions: u32,
    max_varbinds: usize,
    max_rows: usize,
    scalars: Vec<ScalarMetric>,
    scalar_oids: Vec<Oid>,
    tables: Vec<TablePlan>,
    state: Mutex<State>,
    open: Opener,
}

impl SnmpSource {
    pub fn new(plan: &Plan) -> Result<SnmpSource, String> {
        Self::with_opener(plan, udp_opener())
    }

    pub fn with_opener(plan: &Plan, open: Opener) -> Result<SnmpSource, String> {
        let SourceDef::Snmp {
            max_repetitions,
            max_varbinds,
            max_rows,
            tables,
        } = &plan.definition.source
        else {
            return Err("not an snmp definition".into());
        };
        let binding = plan.binding.snmp.as_ref().ok_or(
            "an snmp collector needs snmp = { community_file = \"..\" } in its [collectors.<id>] table",
        )?;
        binding.check()?;
        let target = parse_target(plan.binding.target.as_deref().ok_or(
            "an snmp collector needs a target (an IP address, optionally :port) in its [collectors.<id>] table",
        )?)?;
        let min_interval = Duration::from_secs(binding.min_interval_secs());
        if plan.interval < min_interval {
            return Err(
                "interval_secs is shorter than the minimum interval per target (snmp.min_interval_secs, default 10)"
                    .into(),
            );
        }
        let mut scalars = Vec::new();
        let mut scalar_oids: BTreeSet<Oid> = BTreeSet::new();
        let mut table_metrics: BTreeMap<String, Vec<(String, MetricKind, MetricExpr, Oid)>> =
            BTreeMap::new();
        for (name, metric) in &plan.definition.metrics {
            let expr = parse_expr(&metric.expr)?;
            match expr.target.clone() {
                Target::Scalar(oid) => {
                    scalar_oids.insert(oid.clone());
                    scalars.push(ScalarMetric {
                        name: name.clone(),
                        kind: metric.kind,
                        expr,
                        oid,
                    });
                }
                Target::Column { table, oid } => {
                    table_metrics.entry(table).or_default().push((
                        name.clone(),
                        metric.kind,
                        expr,
                        oid,
                    ));
                }
            }
        }
        let mut plans = Vec::new();
        for (table_name, def) in tables {
            let metrics = table_metrics.remove(table_name).unwrap_or_default();
            let mut columns: Vec<Oid> = Vec::new();
            let mut planned = Vec::new();
            for (name, kind, expr, oid) in metrics {
                let column = match columns.iter().position(|c| *c == oid) {
                    Some(i) => i,
                    None => {
                        columns.push(oid);
                        columns.len() - 1
                    }
                };
                planned.push(TableMetric {
                    name,
                    kind,
                    expr,
                    column,
                });
            }
            let name_column = match &def.name_oid {
                Some(text) => {
                    let oid = Oid::parse(text).map_err(|e| e.0.to_string())?;
                    Some(match columns.iter().position(|c| *c == oid) {
                        Some(i) => i,
                        None => {
                            columns.push(oid);
                            columns.len() - 1
                        }
                    })
                }
                None => None,
            };
            plans.push(TablePlan {
                index_label: def.index_label().to_string(),
                name_label: def.name_label.clone(),
                columns,
                name_column,
                metrics: planned,
            });
        }
        Ok(SnmpSource {
            target,
            community_file: binding.community_file.clone(),
            min_interval,
            timeout: plan.timeout,
            max_repetitions: max_repetitions.unwrap_or(DEFAULT_MAX_REPETITIONS),
            max_varbinds: max_varbinds.unwrap_or(DEFAULT_MAX_VARBINDS) as usize,
            max_rows: max_rows.unwrap_or(DEFAULT_MAX_ROWS) as usize,
            scalars,
            scalar_oids: scalar_oids.into_iter().collect(),
            tables: plans,
            state: Mutex::new(State {
                last_attempt: None,
                tracker: CounterTracker::new(plan.series_budget),
            }),
            open,
        })
    }

    /// The deadline of the whole run: the collector's timeout less a margin, so that the run ends on its
    /// own (with its own class) a little before the scheduler gives up on it.
    fn deadline(&self) -> Duration {
        self.timeout
            .saturating_sub(DEADLINE_MARGIN)
            .max(MIN_DEADLINE)
    }

    /// The rate limit: no run starts within 80% of the minimum interval of the last one.
    fn admit(&self, started: Instant) -> Result<(), SourceError> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(last) = state.last_attempt {
            let floor = self.min_interval * 4 / 5;
            if started.saturating_duration_since(last) < floor {
                return Err(SourceError("rate_limited"));
            }
        }
        state.last_attempt = Some(started);
        Ok(())
    }

    fn emit_scalars(
        &self,
        em: &mut Emitter,
        tracker: &mut CounterTracker,
        values: &BTreeMap<Oid, Value>,
        at: Instant,
    ) {
        for metric in &self.scalars {
            if let Some(value) = values.get(&metric.oid) {
                emit_reading(
                    em,
                    tracker,
                    &metric.name,
                    metric.kind,
                    &metric.expr,
                    Vec::new(),
                    value,
                    at,
                );
            }
        }
    }

    fn emit_table(
        &self,
        em: &mut Emitter,
        tracker: &mut CounterTracker,
        table: &TablePlan,
        rows: &Rows,
        at: Instant,
    ) {
        if rows.truncated {
            em.dropped += 1;
        }
        for (index, cells) in &rows.rows {
            let mut labels = vec![(table.index_label.clone(), dotted(index))];
            if let (Some(label), Some(column)) = (&table.name_label, table.name_column) {
                if let Some(Some(value)) = cells.get(column) {
                    if let Some(text) = text_of(value).filter(|t| !t.is_empty()) {
                        labels.push((label.clone(), text));
                    }
                }
            }
            for metric in &table.metrics {
                if let Some(Some(value)) = cells.get(metric.column) {
                    emit_reading(
                        em,
                        tracker,
                        &metric.name,
                        metric.kind,
                        &metric.expr,
                        labels.clone(),
                        value,
                        at,
                    );
                }
            }
        }
    }
}

/// Failures after which more requests are pointless (the device is gone, the budget is spent) or unsafe.
fn stops_the_run(class: &str) -> bool {
    matches!(
        class,
        "timeout" | "io" | "refused" | "flood" | "limit" | "rng" | "socket" | "request"
    )
}

impl Source for SnmpSource {
    fn run(&self, em: &mut Emitter, started: Instant) -> Result<(), SourceError> {
        self.admit(started)?;
        let community = read_community(&self.community_file).map_err(|e| SourceError(e.0))?;
        let mut session =
            (self.open)(self.target, community, self.deadline()).map_err(|e| SourceError(e.0))?;
        let mut budget = Budget::new(self.max_varbinds);
        let mut failure: Option<SnmpError> = None;
        // the network first, with no lock held (a stop of the collector must not wait for a slow device)
        let mut scalar_values = BTreeMap::new();
        let mut table_rows: Vec<(usize, Rows)> = Vec::new();
        if !self.scalar_oids.is_empty() {
            match get_scalars(&mut *session, &self.scalar_oids, &mut budget) {
                Ok(values) => scalar_values = values,
                Err(e) => failure = Some(e),
            }
        }
        if failure.is_none_or(|e| !stops_the_run(e.0)) {
            for (i, table) in self.tables.iter().enumerate() {
                match walk_table(
                    &mut *session,
                    &table.columns,
                    self.max_rows,
                    self.max_repetitions,
                    &mut budget,
                ) {
                    Ok(rows) => table_rows.push((i, rows)),
                    Err(e) => {
                        failure.get_or_insert(e);
                        if stops_the_run(e.0) {
                            break;
                        }
                    }
                }
            }
        }
        drop(session);
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.emit_scalars(em, &mut state.tracker, &scalar_values, started);
        for (i, rows) in &table_rows {
            self.emit_table(em, &mut state.tracker, &self.tables[*i], rows, started);
        }
        state.tracker.finish_run();
        match failure {
            Some(e) => Err(SourceError(e.0)),
            None => Ok(()),
        }
    }

    fn stop(&self) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .tracker
            .clear();
    }
}

fn dotted(index: &[u32]) -> String {
    index
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

/// The text of a value, for a label: an OCTET STRING that is text as it is, any other octets as
/// `0x` and hex (a MAC address), an address or OID in its usual form, a number in decimal.
pub fn text_of(value: &Value) -> Option<String> {
    match value {
        Value::OctetString(bytes) => Some(match std::str::from_utf8(bytes) {
            Ok(s) if !s.chars().any(char::is_control) => s.to_string(),
            _ => {
                let mut out = String::from("0x");
                for b in bytes.iter().take(64) {
                    out.push_str(&format!("{b:02x}"));
                }
                out
            }
        }),
        Value::IpAddress(o) => Some(format!("{}.{}.{}.{}", o[0], o[1], o[2], o[3])),
        Value::ObjectId(oid) => Some(oid.to_string()),
        Value::Integer(v) => Some(v.to_string()),
        Value::Counter32(v) | Value::Gauge32(v) | Value::TimeTicks(v) => Some(v.to_string()),
        Value::Counter64(v) => Some(v.to_string()),
        Value::Opaque(_)
        | Value::Null
        | Value::NoSuchObject
        | Value::NoSuchInstance
        | Value::EndOfMibView => None,
    }
}

enum Reading {
    Number(f64),
    Counter { raw: u64, bits: u8 },
    Info(String),
}

fn reading(expr: &MetricExpr, kind: MetricKind, value: &Value) -> Option<Reading> {
    if expr.info.is_some() {
        return text_of(value).map(Reading::Info);
    }
    if kind == MetricKind::Rate {
        return match value {
            Value::Counter32(v) => Some(Reading::Counter {
                raw: u64::from(*v),
                bits: 32,
            }),
            Value::Counter64(v) => Some(Reading::Counter { raw: *v, bits: 64 }),
            _ => None,
        };
    }
    if expr.text {
        let Value::OctetString(bytes) = value else {
            return None;
        };
        return std::str::from_utf8(bytes)
            .ok()?
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite())
            .map(Reading::Number);
    }
    let number = match value {
        Value::Integer(v) => f64::from(*v),
        Value::Counter32(v) | Value::Gauge32(v) | Value::TimeTicks(v) => f64::from(*v),
        Value::Counter64(v) => *v as f64,
        _ => return None,
    };
    if let Some(map) = &expr.map {
        let key = match value {
            Value::Integer(v) => i64::from(*v),
            Value::Gauge32(v) | Value::Counter32(v) | Value::TimeTicks(v) => i64::from(*v),
            _ => return None,
        };
        return map
            .entries
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| *v)
            .or(map.default)
            .map(Reading::Number);
    }
    if kind == MetricKind::Counter {
        if let Value::Counter32(v) = value {
            return Some(Reading::Counter {
                raw: u64::from(*v),
                bits: 32,
            });
        }
        if let Value::Counter64(v) = value {
            return Some(Reading::Counter { raw: *v, bits: 64 });
        }
    }
    Some(Reading::Number(number))
}

#[allow(clippy::too_many_arguments)]
fn emit_reading(
    em: &mut Emitter,
    tracker: &mut CounterTracker,
    name: &str,
    kind: MetricKind,
    expr: &MetricExpr,
    mut labels: Vec<(String, String)>,
    value: &Value,
    at: Instant,
) {
    match reading(expr, kind, value) {
        None => em.invalid += 1,
        Some(Reading::Info(text)) => {
            if let Some(label) = &expr.info {
                labels.push((label.clone(), text));
            }
            em.emit(name, &labels, 1.0);
        }
        Some(Reading::Number(n)) => {
            em.emit(name, &labels, n * expr.scale);
        }
        Some(Reading::Counter { raw, bits }) => match kind {
            MetricKind::Rate => {
                if let Some(rate) = tracker.rate(series_key(name, &labels), raw, bits, at) {
                    em.emit(name, &labels, rate * expr.scale);
                }
            }
            _ => {
                em.emit(name, &labels, raw as f64 * expr.scale);
            }
        },
    }
}
