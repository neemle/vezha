//! The text extraction language of `http_text` and `tcp_text` (VEZHA-208 S4a): how a metric of a
//! definition reads a number out of a plain-text answer, shared by the two sources. No I/O here: a body
//! of bytes goes in, points go into the run's `Emitter`.
//!
//! A metric's `expr` starts with a VERB:
//!
//! | expr | reads | example |
//! |---|---|---|
//! | `kv <key>` | the line `key<separator>value` (first line of that key wins; a `#` line is a comment) | `kv Total Accesses` |
//! | `kv <key> is <word>` | 1 when the value's first word is `word` (any case), else 0 | `kv role is master` |
//! | `col <row> <n>` | the n-th (1-based) whitespace-separated column of the row-th (1-based) non-blank line | `col 3 2` |
//! | `csv <column> [where <c>=<v> ...] [is <word>]` | a column of a CSV document whose first line is the header (a leading `#` and blanks of it are dropped) | `csv scur where svname=FRONTEND` |
//! | `re <pattern>` | a regular expression over the whole text with a named group `value` (the number) and named groups as labels | `re (?m)^Writing:\s*(?P<value>\d+)` |
//!
//! The document is described once, in the `[source]` table: `separator` of the `kv` lines (`":"` default,
//! `"="`, `" "` or a tab), `line_prefix` (a prefix that a `kv` line must have and that is cut off: memcached
//! prints `STAT name value`, so `separator = " "` and `line_prefix = "STAT "`) and `delimiter` of the CSV
//! (`","` default, `";"`, a tab or `"|"`). CRLF and LF line ends are both read.
//!
//! WHAT A VALUE IS. The first whitespace-separated word of what the verb found, read as a decimal number
//! (digits, `.`, `-`, `+`, `e`): `NaN`, `inf`, hex, `1_000` and anything longer than 40 characters are not
//! numbers and emit nothing (a point that is not a finite number is never emitted), and neither is a word
//! such as `1.00M`. A `kv` or `csv` metric with `is` is 1 or 0 and must be a gauge. Series that fall
//! together (the same labels) are combined with the metric's `aggregate`; `rate` is the per-second change
//! of a cumulative number, as in the other sources.
//!
//! BOUNDS (each with a test): the answer is cut by the binding's `max_response_bytes` before it gets
//! here; at most 20 000 non-blank lines are read, a line over 16 KiB is skipped and counted, a CSV has at
//! most 512 columns a row and 200 000 cells in all, NUL bytes anywhere make the answer binary (a parse
//! failure: a text page has none), invalid UTF-8 is read as replacement characters, and every `re`
//! pattern is under the limits and the circuit breaker of `pattern.rs` and `regex_metric.rs` (S2 QA F-11:
//! the regex engine is linear in its input but the constant is the size of the program, so a pattern that
//! takes a second over a page twice is switched off for the life of the collector). Label values are cut
//! and sanitised by the emitter like every label, and the series budget is the emitter's.
//!
//! An answer in which NO metric of the definition found a reading (an HTML error page, `-NOAUTH ...`, an
//! empty body, a binary) is the failure class `parse`: `up` is 0, as for an exposition that is not one.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::time::Instant;

use super::regex_metric::{RegexMetric, FILE_SLOW_AFTER, FILE_STRIKES};
use super::SourceError;
use crate::adapters::declarative::binding::Plan;
use crate::adapters::declarative::definition::{
    Aggregate, LabelSpec, MetricDef, MetricKind, SourceDef,
};
use crate::adapters::declarative::emit::{aggregate, apply_kind, Emitter, Groups, RateTracker};
use crate::adapters::declarative::pattern;

/// The most non-blank lines of an answer that are read.
pub const MAX_LINES: usize = 20_000;
/// The longest line that is read (a longer one is skipped and counted).
pub const MAX_LINE_BYTES: usize = pattern::MAX_LINE_BYTES;
pub const MAX_COLUMNS: usize = 512;
pub const MAX_CELLS: usize = 200_000;
/// The most matches of one `re` pattern that are read.
pub const MAX_MATCHES: usize = 10_000;
pub const MAX_ROW: usize = 1000;
pub const MAX_COL: usize = 64;
pub const MAX_FILTERS: usize = 4;
/// The longest key of a `kv` verb, the longest word of an `is`, the longest column name.
pub const MAX_KEY_CHARS: usize = 128;
pub const MAX_WORD_CHARS: usize = 32;
pub const MAX_COLUMN_CHARS: usize = 64;
pub const MAX_NUMBER_CHARS: usize = 40;

/// How a text answer is divided (the `[source]` table of the definition).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextFormat {
    pub separator: char,
    pub line_prefix: Option<String>,
    pub delimiter: char,
}

impl Default for TextFormat {
    fn default() -> Self {
        Self {
            separator: ':',
            line_prefix: None,
            delimiter: ',',
        }
    }
}

fn one_of(value: &str, allowed: &[char], what: &str) -> Result<char, String> {
    let mut chars = value.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) if allowed.contains(&c) => Ok(c),
        _ => Err(format!(
            "{what} is one of: {}",
            allowed
                .iter()
                .map(|c| if *c == '\t' {
                    "tab".to_string()
                } else {
                    format!("`{c}`")
                })
                .collect::<Vec<_>>()
                .join(" ")
        )),
    }
}

impl TextFormat {
    pub fn new(
        separator: Option<&str>,
        line_prefix: Option<&str>,
        delimiter: Option<&str>,
    ) -> Result<TextFormat, String> {
        let separator = match separator {
            Some(s) => one_of(s, &[':', '=', ' ', '\t'], "separator")?,
            None => ':',
        };
        let delimiter = match delimiter {
            Some(s) => one_of(s, &[',', ';', '\t', '|'], "delimiter")?,
            None => ',',
        };
        let line_prefix = match line_prefix {
            Some(p) => {
                if p.is_empty()
                    || p.len() > 32
                    || !p.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
                {
                    return Err("line_prefix is 1 to 32 printable ASCII characters".into());
                }
                Some(p.to_string())
            }
            None => None,
        };
        Ok(TextFormat {
            separator,
            line_prefix,
            delimiter,
        })
    }

    /// The format of a text source, `None` for any other kind.
    pub fn of(source: &SourceDef) -> Option<Result<TextFormat, String>> {
        match source {
            SourceDef::HttpText {
                separator,
                line_prefix,
                delimiter,
                ..
            }
            | SourceDef::TcpText {
                separator,
                line_prefix,
                delimiter,
                ..
            } => Some(TextFormat::new(
                separator.as_deref(),
                line_prefix.as_deref(),
                delimiter.as_deref(),
            )),
            _ => None,
        }
    }
}

// ── the expression ───────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expr {
    Kv {
        key: String,
        is: Option<String>,
    },
    Col {
        row: usize,
        col: usize,
    },
    Csv {
        column: String,
        filters: Vec<(String, String)>,
        is: Option<String>,
    },
    Re {
        pattern: String,
    },
}

const VERBS: &str =
    "expr of a text source starts with kv, col, csv or re (kv <key>, col <row> <n>, csv <column>, re <pattern>)";

fn word_ok(w: &str, max: usize) -> bool {
    !w.is_empty()
        && w.chars().count() <= max
        && w.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// `rest` without a trailing ` is <word>`, and the word.
fn split_is(rest: &str) -> (&str, Option<&str>) {
    if let Some(i) = rest.rfind(" is ") {
        let word = rest[i + 4..].trim();
        if word_ok(word, MAX_WORD_CHARS) {
            return (rest[..i].trim_end(), Some(word));
        }
    }
    (rest, None)
}

pub fn parse_expr(expr: &str) -> Result<Expr, String> {
    let Some((verb, rest)) = expr.split_once(' ') else {
        return Err(VERBS.into());
    };
    match verb {
        "kv" => {
            let (key, is) = split_is(rest.trim());
            if key.is_empty()
                || key.chars().count() > MAX_KEY_CHARS
                || key.chars().any(char::is_control)
            {
                return Err(
                    "kv needs a key of 1 to 128 characters without control characters".into(),
                );
            }
            Ok(Expr::Kv {
                key: key.to_string(),
                is: is.map(str::to_string),
            })
        }
        "col" => {
            let mut it = rest.split_whitespace();
            let (Some(row), Some(col), None) = (it.next(), it.next(), it.next()) else {
                return Err("col needs a row and a column: col <row> <n>".into());
            };
            let row: usize = row
                .parse()
                .map_err(|_| "col: the row is a number".to_string())?;
            let col: usize = col
                .parse()
                .map_err(|_| "col: the column is a number".to_string())?;
            if !(1..=MAX_ROW).contains(&row) || !(1..=MAX_COL).contains(&col) {
                return Err("col: the row is 1..=1000 and the column 1..=64".into());
            }
            Ok(Expr::Col { row, col })
        }
        "csv" => {
            let mut tokens = rest.split_whitespace();
            let column = tokens.next().ok_or("csv needs a column name")?;
            if !word_ok(column, MAX_COLUMN_CHARS) {
                return Err("a csv column name is 1 to 64 of letters, digits, _ . -".into());
            }
            let mut filters = Vec::new();
            let mut is = None;
            let mut in_where = false;
            while let Some(token) = tokens.next() {
                match token {
                    "where" if !in_where && filters.is_empty() => in_where = true,
                    "is" => {
                        let word = tokens.next().ok_or("csv: `is` needs a word")?;
                        if !word_ok(word, MAX_WORD_CHARS) || tokens.next().is_some() {
                            return Err("csv: `is <word>` ends the expression".into());
                        }
                        is = Some(word.to_string());
                    }
                    t if in_where => {
                        let (c, v) = t.split_once('=').ok_or("csv: a filter is column=value")?;
                        if !word_ok(c, MAX_COLUMN_CHARS) || v.is_empty() || v.chars().count() > 64 {
                            return Err("csv: a filter is column=value (a name, a value of 1 to 64 characters)".into());
                        }
                        if filters.len() >= MAX_FILTERS {
                            return Err("csv: more than 4 filters".into());
                        }
                        filters.push((c.to_string(), v.to_string()));
                    }
                    _ => return Err("csv <column> [where c=v ...] [is word]".into()),
                }
            }
            if in_where && filters.is_empty() {
                return Err("csv: `where` needs a filter".into());
            }
            Ok(Expr::Csv {
                column: column.to_string(),
                filters,
                is,
            })
        }
        "re" => {
            let pattern = rest.trim_start();
            if pattern.is_empty() {
                return Err("re needs a pattern".into());
            }
            Ok(Expr::Re {
                pattern: pattern.to_string(),
            })
        }
        _ => Err(VERBS.into()),
    }
}

/// Everything about one metric of a text definition that the definition can get wrong, apart from the
/// shape of its labels list (the caller checks that): the verb, the pattern, the labels against the
/// verb, `is` and the kind, the key against the separator.
pub fn check_metric(m: &MetricDef, fmt: &TextFormat) -> Result<(), String> {
    let expr = parse_expr(&m.expr)?;
    let labels = m.labels.names();
    match &expr {
        Expr::Kv { key, is } => {
            if !labels.is_empty() {
                return Err("a kv metric has no labels".into());
            }
            if fmt.separator != ' ' && key.contains(fmt.separator) {
                return Err("the key of a kv metric cannot contain the separator".into());
            }
            if is.is_some() && m.kind != MetricKind::Gauge {
                return Err("a metric with `is` is a gauge".into());
            }
        }
        Expr::Col { .. } => {
            if !labels.is_empty() {
                return Err("a col metric has no labels".into());
            }
        }
        Expr::Csv { is, .. } => {
            if is.is_some() && m.kind != MetricKind::Gauge {
                return Err("a metric with `is` is a gauge".into());
            }
        }
        Expr::Re { pattern } => {
            let re = pattern::compile(pattern)?;
            let groups = pattern::group_names(&re);
            if labels.iter().any(|l| !groups.contains(l)) {
                return Err("a label is not a named group of the pattern".into());
            }
            if !groups.iter().any(|g| g == "value") {
                return Err("a re pattern needs a (?P<value>...) group".into());
            }
        }
    }
    if !matches!(m.labels, LabelSpec::List(_)) {
        return Err("labels of this source are a list of label names".into());
    }
    Ok(())
}

// ── reading numbers and cells ────────────────────────────────────────────────────────────────────

/// A decimal number or nothing (see the module text).
pub fn number(token: &str) -> Option<f64> {
    let t = token.trim_end_matches([',', ';']);
    if t.is_empty() || t.len() > MAX_NUMBER_CHARS {
        return None;
    }
    if !t
        .bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'+' | b'e' | b'E'))
    {
        return None;
    }
    t.parse::<f64>().ok().filter(|v| v.is_finite())
}

/// The value of what a verb found: its first word as a number, or (`is`) 1 / 0.
fn reading(text: &str, is: Option<&str>) -> Option<f64> {
    let word = text.split_whitespace().next().unwrap_or("");
    match is {
        Some(want) => Some(if word.eq_ignore_ascii_case(want) {
            1.0
        } else {
            0.0
        }),
        None => number(word),
    }
}

/// The cells of one CSV line: a cell may be quoted (`"a,b"`, `""` is a quote); an unterminated quote runs to
/// the end of the line; at most [`MAX_COLUMNS`] cells.
pub fn split_csv(line: &str, delimiter: char) -> Vec<Cow<'_, str>> {
    let mut cells = Vec::new();
    let mut rest = line;
    loop {
        if cells.len() >= MAX_COLUMNS {
            break;
        }
        if let Some(quoted) = rest.strip_prefix('"') {
            let mut owned = String::new();
            let mut chars = quoted.char_indices().peekable();
            let mut end = quoted.len();
            let mut closed = false;
            while let Some((i, c)) = chars.next() {
                if c == '"' {
                    if let Some((_, '"')) = chars.peek() {
                        owned.push('"');
                        chars.next();
                        continue;
                    }
                    end = i + 1;
                    closed = true;
                    break;
                }
                owned.push(c);
            }
            cells.push(Cow::Owned(owned));
            if !closed {
                break;
            }
            // after the closing quote: up to the next delimiter (junk before it is dropped)
            let tail = &quoted[end..];
            match tail.find(delimiter) {
                Some(i) => rest = &tail[i + delimiter.len_utf8()..],
                None => break,
            }
        } else {
            match rest.find(delimiter) {
                Some(i) => {
                    cells.push(Cow::Borrowed(&rest[..i]));
                    rest = &rest[i + delimiter.len_utf8()..];
                }
                None => {
                    cells.push(Cow::Borrowed(rest));
                    break;
                }
            }
        }
    }
    cells
}

// ── the engine ───────────────────────────────────────────────────────────────────────────────────

enum Compiled {
    Kv {
        key: String,
        is: Option<String>,
    },
    Col {
        row: usize,
        col: usize,
    },
    Csv {
        column: String,
        filters: Vec<(String, String)>,
        is: Option<String>,
    },
    Re(Box<RegexMetric>),
}

struct Metric {
    name: String,
    what: Compiled,
    kind: MetricKind,
    aggregate: Aggregate,
    /// The allow-list of labels (CSV: header names), sorted.
    labels: Vec<String>,
}

/// One reading of a metric: its labels and its value.
type Reading = (Vec<(String, String)>, f64);

/// The mapping of a text answer into points, for one definition.
pub struct TextEngine {
    format: TextFormat,
    metrics: Vec<Metric>,
    rate: Mutex<RateTracker>,
}

/// A CSV document read once for all the `csv` metrics of a run.
struct Csv<'a> {
    index: HashMap<String, usize>,
    rows: Vec<Vec<Cow<'a, str>>>,
}

impl TextEngine {
    pub fn new(plan: &Plan, format: TextFormat) -> Result<TextEngine, String> {
        let mut metrics = Vec::new();
        for (name, m) in &plan.definition.metrics {
            let what = match parse_expr(&m.expr)? {
                Expr::Kv { key, is } => Compiled::Kv { key, is },
                Expr::Col { row, col } => Compiled::Col { row, col },
                Expr::Csv {
                    column,
                    filters,
                    is,
                } => Compiled::Csv {
                    column,
                    filters,
                    is,
                },
                Expr::Re { pattern } => {
                    let as_pattern = MetricDef {
                        expr: pattern,
                        ..m.clone()
                    };
                    Compiled::Re(Box::new(RegexMetric::new(
                        name,
                        &as_pattern,
                        FILE_SLOW_AFTER,
                        FILE_STRIKES,
                    )?))
                }
            };
            let mut labels = m.labels.names().to_vec();
            labels.sort();
            metrics.push(Metric {
                name: name.clone(),
                what,
                kind: m.kind,
                aggregate: m.aggregate,
                labels,
            });
        }
        Ok(TextEngine {
            format,
            metrics,
            rate: Mutex::new(RateTracker::new(plan.series_budget * 2)),
        })
    }

    pub fn clear(&self) {
        self.rate.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    /// The points of one answer. `parse` when no metric found a reading (see the module text).
    pub fn map(&self, body: &[u8], em: &mut Emitter, now: Instant) -> Result<(), SourceError> {
        if body.contains(&0) {
            return Err(SourceError("parse"));
        }
        let text = String::from_utf8_lossy(body);
        let lines = self.lines(&text, em);
        let kv = self.kv_index(&lines);
        let csv = self.csv(&lines, em);
        let mut tracker = self.rate.lock().unwrap_or_else(|e| e.into_inner());
        let mut found = 0usize;
        for metric in &self.metrics {
            let readings: Vec<Reading> = match &metric.what {
                Compiled::Kv { key, is } => kv
                    .get(key.as_str())
                    .and_then(|v| reading(v, is.as_deref()))
                    .map(|v| (Vec::new(), v))
                    .into_iter()
                    .collect(),
                Compiled::Col { row, col } => lines
                    .get(row - 1)
                    .and_then(|l| l.split_whitespace().nth(col - 1))
                    .and_then(number)
                    .map(|v| (Vec::new(), v))
                    .into_iter()
                    .collect(),
                Compiled::Csv {
                    column,
                    filters,
                    is,
                } => csv_readings(csv.as_ref(), column, filters, is.as_deref(), &metric.labels),
                Compiled::Re(re) => self.re_readings(re, &text, &metric.labels, em),
            };
            found += readings.len();
            let mut groups: Groups = BTreeMap::new();
            for (labels, value) in readings {
                groups.entry(labels).or_default().push(value);
            }
            for (labels, values) in groups {
                let value = aggregate(metric.aggregate, &values);
                if let Some(v) =
                    apply_kind(metric.kind, &mut tracker, &metric.name, &labels, value, now)
                {
                    em.emit(&metric.name, &labels, v);
                }
            }
        }
        tracker.finish_run();
        if found == 0 {
            return Err(SourceError("parse"));
        }
        Ok(())
    }

    /// The non-blank lines, CRLF cut, under the line and line-count bounds.
    fn lines<'a>(&self, text: &'a str, em: &mut Emitter) -> Vec<&'a str> {
        let mut lines = Vec::new();
        for raw in text.split('\n') {
            let line = raw.strip_suffix('\r').unwrap_or(raw);
            if line.trim().is_empty() {
                continue;
            }
            if lines.len() >= MAX_LINES {
                em.invalid += 1;
                break;
            }
            if line.len() > MAX_LINE_BYTES {
                em.invalid += 1;
                continue;
            }
            lines.push(line);
        }
        lines
    }

    /// `key -> value text` of the `kv` lines, the first of a key winning.
    fn kv_index<'a>(&self, lines: &[&'a str]) -> HashMap<&'a str, &'a str> {
        let mut index = HashMap::new();
        if !self
            .metrics
            .iter()
            .any(|m| matches!(m.what, Compiled::Kv { .. }))
        {
            return index;
        }
        for line in lines {
            let line = line.trim_start();
            if line.starts_with('#') {
                continue;
            }
            let line = match &self.format.line_prefix {
                Some(prefix) => match line.strip_prefix(prefix.as_str()) {
                    Some(rest) => rest,
                    None => continue,
                },
                None => line,
            };
            let Some((key, value)) = line.split_once(self.format.separator) else {
                continue;
            };
            let key = key.trim();
            if !key.is_empty() {
                index.entry(key).or_insert_with(|| value.trim());
            }
        }
        index
    }

    /// The header and the rows of the CSV, when a metric reads one.
    fn csv<'a>(&self, lines: &[&'a str], em: &mut Emitter) -> Option<Csv<'a>> {
        if !self
            .metrics
            .iter()
            .any(|m| matches!(m.what, Compiled::Csv { .. }))
        {
            return None;
        }
        let header_line = lines.first()?.trim_start_matches('#').trim();
        let mut index = HashMap::new();
        for (i, name) in split_csv(header_line, self.format.delimiter)
            .iter()
            .enumerate()
        {
            index.entry(name.trim().to_string()).or_insert(i);
        }
        let mut rows = Vec::new();
        let mut cells = 0usize;
        for line in &lines[1..] {
            let row = split_csv(line, self.format.delimiter);
            cells += row.len();
            if cells > MAX_CELLS {
                em.invalid += 1;
                break;
            }
            rows.push(row);
        }
        Some(Csv { index, rows })
    }

    fn re_readings(
        &self,
        metric: &RegexMetric,
        text: &str,
        labels: &[String],
        em: &mut Emitter,
    ) -> Vec<Reading> {
        if metric.switched_off() {
            return Vec::new();
        }
        let started = Instant::now();
        let matches: Vec<_> = metric.re.captures_iter(text).take(MAX_MATCHES).collect();
        if metric.account(started) {
            tracing::error!(
                metric = %metric.name,
                "a text pattern took too long on an answer too often: it is switched off for this collector"
            );
        }
        let mut out = Vec::new();
        for caps in matches {
            let Some(value) = metric.value_of(&caps) else {
                em.invalid += 1;
                continue;
            };
            let mut l = metric.labels_of(&caps);
            l.retain(|(k, _)| labels.contains(k));
            l.sort();
            out.push((l, value));
        }
        out
    }
}

fn csv_readings(
    csv: Option<&Csv>,
    column: &str,
    filters: &[(String, String)],
    is: Option<&str>,
    labels: &[String],
) -> Vec<Reading> {
    let Some(csv) = csv else {
        return Vec::new();
    };
    let Some(&value_at) = csv.index.get(column) else {
        return Vec::new();
    };
    // a filter or a label on a column the header does not have: nothing matches / the label is absent
    let mut wanted = Vec::with_capacity(filters.len());
    for (c, v) in filters {
        match csv.index.get(c.as_str()) {
            Some(&i) => wanted.push((i, v.as_str())),
            None => return Vec::new(),
        }
    }
    let label_at: Vec<(&str, usize)> = labels
        .iter()
        .filter_map(|l| csv.index.get(l.as_str()).map(|&i| (l.as_str(), i)))
        .collect();
    let mut out = Vec::new();
    for row in &csv.rows {
        if !wanted
            .iter()
            .all(|(i, v)| row.get(*i).is_some_and(|cell| cell.trim() == *v))
        {
            continue;
        }
        let Some(cell) = row.get(value_at) else {
            continue;
        };
        let Some(value) = reading(cell, is) else {
            continue;
        };
        let mut l: Vec<(String, String)> = label_at
            .iter()
            .filter_map(|(name, i)| {
                row.get(*i)
                    .map(|c| ((*name).to_string(), c.trim().to_string()))
            })
            .collect();
        l.sort();
        out.push((l, value));
    }
    out
}
