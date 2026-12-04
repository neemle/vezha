//! What an SNMP definition says (VEZHA-208 S4b): the shape of what to read, as data.
//!
//! ```toml
//! [source]
//! kind = "snmp"
//! max_repetitions = 10        # rows a GETBULK asks for, 1..=50, default 10
//! max_varbinds = 1000         # the most bindings one run may receive, 1..=5000, default 1000
//! max_rows = 200              # the most rows one table may have, 1..=1000, default 200
//!
//! [source.tables.interfaces]  # a table: the label the row index goes into, and (optionally) a column
//! index_label = "ifindex"     #   of names that becomes a second label (an index-to-label mapping)
//! name_oid = "1.3.6.1.2.1.31.1.1.1.1"
//! name_label = "ifname"
//!
//! [metrics.uptime_s]
//! unit = "s"
//! expr = "get 1.3.6.1.2.1.1.3.0 scale 0.01"         # a scalar: TimeTicks in hundredths of a second
//!
//! [metrics.if_in_octets_per_s]
//! kind = "rate"
//! expr = "col interfaces 1.3.6.1.2.1.31.1.1.1.6"    # a column of the table, one series per row
//! ```
//!
//! The `expr` of an SNMP metric is a few words:
//!
//! * `get <oid>`: the value of a scalar (the OID with its instance, usually `.0`);
//! * `col <table> <oid>`: a column of a table declared in `[source.tables.<table>]`; one series per row,
//!   labelled with the row index (and the name column's text when the table has one);
//! * `scale <number>`: multiply the number read (a TimeTicks value times 0.01 is seconds);
//! * `map <int>=<number>,...[,*=<number>]`: an enumeration to numbers (`1=1,*=0` is "up is 1, anything
//!   else 0"); a value with no entry and no `*` is dropped and counted;
//! * `text`: an OCTET STRING read as a decimal number (UCD-SNMP-MIB writes laLoad as `"0.15"`);
//! * `info <label>`: the metric's value is the constant 1 and the text of the value (an OCTET STRING,
//!   an IP address or an OID) is the label `<label>` of the series: sysDescr as an info label.
//!
//! The definition has the OIDs, the names and the units; it never has the target, the community or
//! any credential (see `config.rs`): `deny_unknown_fields` and the binding keep it so.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;

use super::oid::Oid;
use crate::adapters::declarative::definition::{Definition, MetricDef, MetricKind, SourceDef};
use crate::adapters::declarative::naming::{
    is_secret_or_header_name, valid_label_name, valid_metric_name, INSTANCE_LABEL,
};

pub const DEFAULT_MAX_REPETITIONS: u32 = 10;
pub const MAX_MAX_REPETITIONS: u32 = 50;
pub const DEFAULT_MAX_VARBINDS: u32 = 1000;
pub const MAX_MAX_VARBINDS: u32 = 5000;
pub const DEFAULT_MAX_ROWS: u32 = 200;
pub const MAX_MAX_ROWS: u32 = 1000;
pub const MAX_TABLES: usize = 16;
pub const MAX_MAP_ENTRIES: usize = 32;
pub const DEFAULT_INDEX_LABEL: &str = "index";

/// A table of an SNMP definition.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnmpTable {
    /// The label that receives the row index (the OID suffix after the column), default `index`.
    #[serde(default)]
    pub index_label: Option<String>,
    /// A column of text (ifName, ifDescr) whose value becomes the label `name_label` of the row.
    #[serde(default)]
    pub name_oid: Option<String>,
    #[serde(default)]
    pub name_label: Option<String>,
}

impl SnmpTable {
    pub fn index_label(&self) -> &str {
        self.index_label.as_deref().unwrap_or(DEFAULT_INDEX_LABEL)
    }
}

/// What a metric reads.
#[derive(Debug, Clone, PartialEq)]
pub enum Target {
    Scalar(Oid),
    Column { table: String, oid: Oid },
}

/// An enumeration to numbers.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ValueMap {
    pub entries: Vec<(i64, f64)>,
    pub default: Option<f64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MetricExpr {
    pub target: Target,
    pub scale: f64,
    pub map: Option<ValueMap>,
    pub text: bool,
    pub info: Option<String>,
}

fn word_after<'a>(
    words: &mut impl Iterator<Item = &'a str>,
    what: &str,
) -> Result<&'a str, String> {
    words
        .next()
        .ok_or_else(|| format!("`{what}` needs a value after it"))
}

/// Read the `expr` of an SNMP metric.
pub fn parse_expr(expr: &str) -> Result<MetricExpr, String> {
    let mut words = expr.split_whitespace();
    let target = match words.next() {
        Some("get") => {
            Target::Scalar(Oid::parse(word_after(&mut words, "get")?).map_err(|e| e.0.to_string())?)
        }
        Some("col") => {
            let table = word_after(&mut words, "col")?.to_string();
            if !valid_metric_name(&table) {
                return Err("the table name of `col` must be [a-z][a-z0-9_]*".into());
            }
            let oid = Oid::parse(word_after(&mut words, "col")?).map_err(|e| e.0.to_string())?;
            Target::Column { table, oid }
        }
        _ => return Err("an snmp expr starts with `get <oid>` or `col <table> <oid>`".into()),
    };
    let mut out = MetricExpr {
        target,
        scale: 1.0,
        map: None,
        text: false,
        info: None,
    };
    let mut seen = BTreeSet::new();
    while let Some(word) = words.next() {
        if !seen.insert(word) {
            return Err(format!("`{word}` is given twice"));
        }
        match word {
            "scale" => {
                let n: f64 = word_after(&mut words, "scale")?
                    .parse()
                    .map_err(|_| "scale is a number".to_string())?;
                if !n.is_finite() || n == 0.0 || n.abs() > 1e12 || n.abs() < 1e-12 {
                    return Err("scale is a number between 1e-12 and 1e12 (not 0)".into());
                }
                out.scale = n;
            }
            "map" => out.map = Some(parse_map(word_after(&mut words, "map")?)?),
            "text" => out.text = true,
            "info" => {
                let label = word_after(&mut words, "info")?;
                if !valid_label_name(label)
                    || label == INSTANCE_LABEL
                    || is_secret_or_header_name(label)
                {
                    return Err("the info label is a plain label name (not `instance`, not a credential or header name)".into());
                }
                out.info = Some(label.to_string());
            }
            _ => return Err("an snmp expr has get, col, scale, map, text and info only".into()),
        }
    }
    if out.info.is_some() && (out.map.is_some() || out.text || out.scale != 1.0) {
        return Err(
            "`info` takes the text of the value: it cannot be scaled, mapped or read as a number"
                .into(),
        );
    }
    if out.map.is_some() && out.text {
        return Err("`map` and `text` do not go together".into());
    }
    Ok(out)
}

fn parse_map(text: &str) -> Result<ValueMap, String> {
    let mut map = ValueMap::default();
    for pair in text.split(',') {
        let (key, value) = pair
            .split_once('=')
            .ok_or("map is int=number pairs separated by commas")?;
        let value: f64 = value
            .parse()
            .map_err(|_| "a map value is a number".to_string())?;
        if !value.is_finite() {
            return Err("a map value is a finite number".into());
        }
        if key == "*" {
            if map.default.replace(value).is_some() {
                return Err("map has `*` twice".into());
            }
        } else {
            let key: i64 = key
                .parse()
                .map_err(|_| "a map key is an integer or `*`".to_string())?;
            if map.entries.iter().any(|(k, _)| *k == key) {
                return Err("a map key is given twice".into());
            }
            map.entries.push((key, value));
        }
        if map.entries.len() > MAX_MAP_ENTRIES {
            return Err("a map has at most 32 entries".into());
        }
    }
    Ok(map)
}

/// The checks of a metric of an SNMP definition (called by `Definition::validate`).
pub fn validate_metric(
    metric: &MetricDef,
    tables: &BTreeMap<String, SnmpTable>,
) -> Result<(), String> {
    let expr = parse_expr(&metric.expr)?;
    if !metric.labels.is_empty() {
        return Err("an snmp metric has no labels key: the table gives its labels".into());
    }
    if let Target::Column { table, .. } = &expr.target {
        if !tables.contains_key(table) {
            return Err("the metric reads a table that [source.tables] does not declare".into());
        }
    }
    if expr.info.is_some() && metric.kind != MetricKind::Gauge {
        return Err("an info metric is a gauge".into());
    }
    if metric.kind == MetricKind::Rate && (expr.map.is_some() || expr.text || expr.info.is_some()) {
        return Err("a rate is read from a Counter32 or Counter64 as it is".into());
    }
    Ok(())
}

/// The checks of the `[source]` table and of what the metrics and tables say together.
pub fn validate_source(def: &Definition) -> Result<(), String> {
    let SourceDef::Snmp {
        max_repetitions,
        max_varbinds,
        max_rows,
        tables,
    } = &def.source
    else {
        return Ok(());
    };
    if let Some(n) = max_repetitions {
        if !(1..=MAX_MAX_REPETITIONS).contains(n) {
            return Err("max_repetitions must be 1..=50".into());
        }
    }
    if let Some(n) = max_varbinds {
        if !(1..=MAX_MAX_VARBINDS).contains(n) {
            return Err("max_varbinds must be 1..=5000".into());
        }
    }
    if let Some(n) = max_rows {
        if !(1..=MAX_MAX_ROWS).contains(n) {
            return Err("max_rows must be 1..=1000".into());
        }
    }
    if tables.len() > MAX_TABLES {
        return Err("more than 16 tables".into());
    }
    for (name, table) in tables {
        if !valid_metric_name(name) {
            return Err("a table name must be [a-z][a-z0-9_]*".into());
        }
        let index = table.index_label();
        let check_label = |label: &str| -> Result<(), String> {
            if !valid_label_name(label)
                || label == INSTANCE_LABEL
                || is_secret_or_header_name(label)
            {
                return Err("a table label is a plain label name (not `instance`, not a credential or header name)".into());
            }
            Ok(())
        };
        check_label(index)?;
        match (&table.name_oid, &table.name_label) {
            (None, None) => {}
            (Some(oid), Some(label)) => {
                Oid::parse(oid).map_err(|e| e.0.to_string())?;
                check_label(label)?;
                if label == index {
                    return Err("a table's name_label and index_label differ".into());
                }
            }
            _ => return Err("name_oid and name_label go together".into()),
        }
    }
    // every declared table is read by a metric, every column belongs to one table once
    let mut used = BTreeSet::new();
    let mut columns: BTreeMap<&str, BTreeSet<Oid>> = BTreeMap::new();
    for metric in def.metrics.values() {
        let expr = parse_expr(&metric.expr)?;
        if let Target::Column { table, oid } = expr.target {
            if let Some((name, _)) = tables.get_key_value(&table) {
                used.insert(name.as_str());
                columns.entry(name.as_str()).or_default().insert(oid);
            }
        }
    }
    if let Some(unused) = tables.keys().find(|t| !used.contains(t.as_str())) {
        return Err(format!("the table `{unused}` is read by no metric"));
    }
    for (name, table) in tables {
        let cols = columns.get(name.as_str()).map_or(0, BTreeSet::len);
        // the walk is columns (the metrics' and the name column) in requests of 8
        if cols + usize::from(table.name_oid.is_some()) > 32 {
            return Err("a table has at most 32 columns".into());
        }
    }
    Ok(())
}

/// The label names of the series of `metric`, for the descriptors export (`instance` is added by the
/// caller).
pub fn label_names(def: &Definition, metric: &MetricDef) -> Vec<String> {
    let SourceDef::Snmp { tables, .. } = &def.source else {
        return Vec::new();
    };
    let Ok(expr) = parse_expr(&metric.expr) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    match &expr.target {
        Target::Column { table, .. } => {
            if let Some(t) = tables.get(table) {
                out.push(t.index_label().to_string());
                if let Some(l) = &t.name_label {
                    out.push(l.clone());
                }
            }
        }
        Target::Scalar(_) => {}
    }
    if let Some(l) = expr.info {
        out.push(l);
    }
    out
}
