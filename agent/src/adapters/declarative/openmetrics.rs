//! The text parser of the `openmetrics` source (VEZHA-208 S2): the Prometheus text exposition format
//! (0.0.4) and the OpenMetrics text format, written from their public specifications, not from any
//! product's code.
//!
//! What is read: `# TYPE`, `# HELP`, `# UNIT` (the last two are ignored), `# EOF` (stops the parse),
//! other comments (ignored), sample lines `name{label="value",...} value [timestamp] [# exemplar]` with
//! the escapes `\\`, `\"`, `\n` in label values, a trailing comma, spaces around the parts, CRLF line
//! ends, `NaN`, `+Inf`, `-Inf`. Samples are grouped into families: a counter's `_total`, a histogram's
//! `_bucket` / `_sum` / `_count`, a summary's quantile / `_sum` / `_count` samples belong to the
//! family the `# TYPE` line declared; a sample without a declared family is an untyped family of its
//! own. The timestamp is read and ignored (the point is stamped at the scrape).
//!
//! The parser is total: whatever the bytes are, it returns. A line that is too long (over
//! [`Limits::max_line_bytes`]), not valid text, or not a sample is skipped and counted, never
//! half-read; the sample count is capped; no recursion, no allocation proportional to anything but the
//! input, which the caller has already capped. Non-UTF-8 bytes are replaced, so binary input yields
//! no samples rather than an error.
//!
//! Not supported (the line is counted as malformed): the quoted-name syntax of the newer Prometheus
//! text format (`{"metric.name", "label"="v"}`) and the protobuf and OpenMetrics-protobuf encodings.

use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FamilyKind {
    Counter,
    Gauge,
    Histogram,
    GaugeHistogram,
    Summary,
    Untyped,
    Info,
    StateSet,
    Unknown,
}

/// Which sample of its family a line is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    /// The value of a counter, gauge, info, state set or untyped family.
    Value,
    Bucket,
    Sum,
    Count,
    /// A summary's quantile sample.
    Quantile,
    /// A `_created` timestamp, or a sample that fits no part of its family.
    Other,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Family {
    pub name: String,
    pub kind: FamilyKind,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Sample {
    pub name: String,
    pub labels: Vec<(String, String)>,
    pub value: f64,
    pub part: Part,
    /// Index into [`Parsed::families`].
    pub family: usize,
}

impl Sample {
    pub fn label(&self, name: &str) -> Option<&str> {
        self.labels
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    pub lines: usize,
    /// Lines that were neither a comment nor a valid sample.
    pub malformed: usize,
    /// Lines over the line limit.
    pub too_long: usize,
    /// Valid samples over the sample cap.
    pub samples_dropped: usize,
    /// The input ended with an `# EOF` line (OpenMetrics).
    pub eof_seen: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_line_bytes: usize,
    pub max_samples: usize,
    pub max_labels_per_sample: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_line_bytes: 16 * 1024,
            max_samples: 100_000,
            max_labels_per_sample: 64,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Parsed {
    pub families: Vec<Family>,
    pub samples: Vec<Sample>,
    pub stats: Stats,
}

impl Parsed {
    /// Sample indexes by the sample's name and by its family's name.
    pub fn index(&self) -> HashMap<&str, Vec<usize>> {
        let mut index: HashMap<&str, Vec<usize>> = HashMap::new();
        for (i, s) in self.samples.iter().enumerate() {
            index.entry(s.name.as_str()).or_default().push(i);
            let family = self.families[s.family].name.as_str();
            if family != s.name {
                index.entry(family).or_default().push(i);
            }
        }
        index
    }
}

/// `# TYPE` suffix rules: (suffix, part, the kinds that own it).
const SUFFIXES: [(&str, Part, &[FamilyKind]); 8] = [
    (
        "_bucket",
        Part::Bucket,
        &[FamilyKind::Histogram, FamilyKind::GaugeHistogram],
    ),
    (
        "_sum",
        Part::Sum,
        &[FamilyKind::Histogram, FamilyKind::Summary],
    ),
    (
        "_count",
        Part::Count,
        &[FamilyKind::Histogram, FamilyKind::Summary],
    ),
    ("_gsum", Part::Sum, &[FamilyKind::GaugeHistogram]),
    ("_gcount", Part::Count, &[FamilyKind::GaugeHistogram]),
    ("_total", Part::Value, &[FamilyKind::Counter]),
    ("_info", Part::Value, &[FamilyKind::Info]),
    (
        "_created",
        Part::Other,
        &[
            FamilyKind::Counter,
            FamilyKind::Histogram,
            FamilyKind::Summary,
        ],
    ),
];

struct Builder {
    families: Vec<Family>,
    by_name: HashMap<String, usize>,
}

impl Builder {
    fn declare(&mut self, name: &str, kind: FamilyKind) -> usize {
        if let Some(&i) = self.by_name.get(name) {
            if self.families[i].kind == FamilyKind::Untyped {
                self.families[i].kind = kind;
            }
            return i;
        }
        self.families.push(Family {
            name: name.to_string(),
            kind,
        });
        self.by_name
            .insert(name.to_string(), self.families.len() - 1);
        self.families.len() - 1
    }

    fn resolve(&mut self, name: &str, has_quantile: bool) -> (usize, Part) {
        if let Some(&i) = self.by_name.get(name) {
            let part = match self.families[i].kind {
                FamilyKind::Summary if has_quantile => Part::Quantile,
                FamilyKind::Histogram | FamilyKind::GaugeHistogram | FamilyKind::Summary => {
                    Part::Other
                }
                _ => Part::Value,
            };
            return (i, part);
        }
        for (suffix, part, kinds) in SUFFIXES {
            if let Some(base) = name.strip_suffix(suffix) {
                if let Some(&i) = self.by_name.get(base) {
                    if kinds.contains(&self.families[i].kind) {
                        return (i, part);
                    }
                }
            }
        }
        (self.declare(name, FamilyKind::Untyped), Part::Value)
    }
}

pub fn parse(input: &[u8], limits: &Limits) -> Parsed {
    let mut builder = Builder {
        families: Vec::new(),
        by_name: HashMap::new(),
    };
    let mut samples = Vec::new();
    let mut stats = Stats::default();
    for raw in input.split(|b| *b == b'\n') {
        let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
        if raw.len() > limits.max_line_bytes {
            stats.lines += 1;
            stats.too_long += 1;
            continue;
        }
        let line = String::from_utf8_lossy(raw);
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        stats.lines += 1;
        if let Some(comment) = line.strip_prefix('#') {
            let comment = comment.trim_start();
            if comment == "EOF" {
                stats.eof_seen = true;
                break;
            }
            let mut words = comment.split_whitespace();
            if words.next() == Some("TYPE") {
                if let (Some(name), Some(kind)) = (words.next(), words.next()) {
                    // the families the TYPE lines declare are bounded like the samples: a body of
                    // nothing but TYPE lines would take memory in proportion to its size (the operator
                    // may allow 32 MiB), about 150 bytes a family (QA round, F-3)
                    if builder.families.len() < limits.max_samples {
                        builder.declare(name, kind_of(kind));
                    }
                }
            }
            continue;
        }
        match parse_sample(line, limits) {
            Some((name, labels, value)) => {
                if samples.len() >= limits.max_samples {
                    stats.samples_dropped += 1;
                    continue;
                }
                let has_quantile = labels.iter().any(|(k, _)| k == "quantile");
                let (family, part) = builder.resolve(&name, has_quantile);
                samples.push(Sample {
                    name,
                    labels,
                    value,
                    part,
                    family,
                });
            }
            None => stats.malformed += 1,
        }
    }
    Parsed {
        families: builder.families,
        samples,
        stats,
    }
}

fn kind_of(word: &str) -> FamilyKind {
    match word {
        "counter" => FamilyKind::Counter,
        "gauge" => FamilyKind::Gauge,
        "histogram" => FamilyKind::Histogram,
        "gaugehistogram" => FamilyKind::GaugeHistogram,
        "summary" => FamilyKind::Summary,
        "untyped" => FamilyKind::Untyped,
        "info" => FamilyKind::Info,
        "stateset" => FamilyKind::StateSet,
        _ => FamilyKind::Unknown,
    }
}

type Labels = Vec<(String, String)>;

/// `name{labels} value [timestamp] [# exemplar]`.
fn parse_sample(line: &str, limits: &Limits) -> Option<(String, Labels, f64)> {
    let name_end = line
        .find(|c: char| c == '{' || c.is_whitespace())
        .unwrap_or(line.len());
    let name = &line[..name_end];
    if !valid_metric_name(name) {
        return None;
    }
    let mut rest = &line[name_end..];
    let mut labels = Vec::new();
    if let Some(after) = rest.strip_prefix('{') {
        let (parsed, tail) = parse_labels(after, limits.max_labels_per_sample)?;
        labels = parsed;
        rest = tail;
    }
    let mut tokens = rest.split_whitespace();
    let value = parse_value(tokens.next()?)?;
    match tokens.next() {
        None => {}
        Some("#") => {} // an exemplar follows: not read
        Some(ts) => {
            ts.parse::<f64>().ok()?;
            match tokens.next() {
                None | Some("#") => {}
                Some(_) => return None,
            }
        }
    }
    Some((name.to_string(), labels, value))
}

/// The text after `{`: the label pairs up to the closing `}`, and what follows it.
fn parse_labels(mut s: &str, max_labels: usize) -> Option<(Labels, &str)> {
    let mut labels = Vec::new();
    loop {
        s = s.trim_start();
        if let Some(tail) = s.strip_prefix('}') {
            return Some((labels, tail));
        }
        let eq = s.find('=')?;
        let name = s[..eq].trim();
        if !valid_label_name(name) {
            return None;
        }
        s = s[eq + 1..].trim_start().strip_prefix('"')?;
        let (value, tail) = parse_quoted(s)?;
        if labels.len() >= max_labels {
            return None;
        }
        labels.push((name.to_string(), value));
        s = tail.trim_start();
        if let Some(tail) = s.strip_prefix(',') {
            s = tail;
        } else if !s.starts_with('}') {
            return None;
        }
    }
}

/// The text after an opening `"`: the unescaped value and what follows the closing quote. `\\`, `\"`
/// and `\n` are escapes; any other backslash is kept as it is (the specification leaves it open).
fn parse_quoted(s: &str) -> Option<(String, &str)> {
    let mut out = String::new();
    let mut chars = s.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Some((out, &s[i + 1..])),
            '\\' => match chars.next() {
                Some((_, '\\')) => out.push('\\'),
                Some((_, '"')) => out.push('"'),
                Some((_, 'n')) => out.push('\n'),
                Some((_, other)) => {
                    out.push('\\');
                    out.push(other);
                }
                None => return None,
            },
            _ => out.push(c),
        }
    }
    None
}

fn parse_value(token: &str) -> Option<f64> {
    // Rust's float parser takes `nan`, `inf`, `infinity` in any case with a sign, `1e5`, `.5`; it
    // does not take hexadecimal or digit separators, which the text formats do not use
    token.parse::<f64>().ok()
}

fn valid_metric_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_' || c == ':')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
}

fn valid_label_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

// ── the selector a metric of a definition names ──────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Matcher {
    pub label: String,
    pub equal: bool,
    pub value: String,
}

/// `name`, `name{label="v",other!="w"}`, optionally followed by `::part` (`value`, `bucket`, `sum`,
/// `count`, `quantile`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selector {
    pub name: String,
    pub matchers: Vec<Matcher>,
    pub part: Part,
}

pub const MAX_MATCHERS: usize = 8;

pub fn parse_selector(expr: &str) -> Result<Selector, String> {
    let expr = expr.trim();
    // the `::part` follows the closing brace: a `::` inside a quoted matcher value is text
    let from = expr.rfind('}').map_or(0, |i| i + 1);
    let split = expr[from..]
        .rfind("::")
        .map(|i| (&expr[..from + i], &expr[from + i + 2..]));
    let (body, part) = match split {
        Some((body, part)) => (
            body,
            match part {
                "value" => Part::Value,
                "bucket" => Part::Bucket,
                "sum" => Part::Sum,
                "count" => Part::Count,
                "quantile" => Part::Quantile,
                _ => {
                    return Err(
                        "the part after :: must be value, bucket, sum, count or quantile".into(),
                    )
                }
            },
        ),
        None => (expr, Part::Value),
    };
    let name_end = body.find('{').unwrap_or(body.len());
    let name = body[..name_end].trim();
    if !valid_metric_name(name) {
        return Err("the family name is not a valid metric name".into());
    }
    let mut matchers = Vec::new();
    if name_end < body.len() {
        let inner = body[name_end + 1..]
            .trim_end()
            .strip_suffix('}')
            .ok_or("a { without a closing }")?;
        let mut s = inner;
        loop {
            s = s.trim_start();
            if s.is_empty() {
                break;
            }
            let op = s.find(['=', '!']).ok_or("a matcher needs = or !=")?;
            let label = s[..op].trim();
            if !valid_label_name(label) {
                return Err("a matcher label is not a valid label name".into());
            }
            let (equal, after) = if let Some(a) = s[op..].strip_prefix("!=") {
                (false, a)
            } else if let Some(a) = s[op..].strip_prefix('=') {
                (true, a)
            } else {
                return Err("a matcher needs = or !=".into());
            };
            let after = after
                .trim_start()
                .strip_prefix('"')
                .ok_or("a matcher value must be quoted")?;
            let (value, tail) = parse_quoted(after).ok_or("an unterminated matcher value")?;
            matchers.push(Matcher {
                label: label.to_string(),
                equal,
                value,
            });
            if matchers.len() > MAX_MATCHERS {
                return Err("too many matchers".into());
            }
            s = tail.trim_start();
            if let Some(t) = s.strip_prefix(',') {
                s = t;
            } else if !s.is_empty() {
                return Err("a , is expected between matchers".into());
            }
        }
    }
    Ok(Selector {
        name: name.to_string(),
        matchers,
        part,
    })
}

impl Selector {
    /// Does `sample` (of `family`) match: the family or the sample is called by the selector's name,
    /// the sample is the part asked for, and every matcher holds (a label the sample does not have is
    /// the empty string, as in the Prometheus selector rules).
    pub fn matches(&self, family: &Family, sample: &Sample) -> bool {
        (family.name == self.name || sample.name == self.name)
            && sample.part == self.part
            && self.matchers.iter().all(|m| {
                let actual = sample.label(&m.label).unwrap_or("");
                (actual == m.value) == m.equal
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(text: &str) -> Parsed {
        parse(text.as_bytes(), &Limits::default())
    }

    fn only(text: &str) -> Sample {
        let parsed = p(text);
        assert_eq!(parsed.samples.len(), 1, "{parsed:?}");
        parsed.samples[0].clone()
    }

    fn l(k: &str, v: &str) -> (String, String) {
        (k.to_string(), v.to_string())
    }

    #[test]
    fn a_plain_sample_and_the_value_forms() {
        let s = only("up 1\n");
        assert_eq!((s.name.as_str(), s.value), ("up", 1.0));
        for (text, want) in [
            ("m 3.5", 3.5),
            ("m -2", -2.0),
            ("m +7", 7.0),
            ("m 1e3", 1000.0),
            ("m 1.5E-2", 0.015),
            ("m .5", 0.5),
            ("m 0", 0.0),
        ] {
            assert_eq!(only(text).value, want, "{text}");
        }
    }

    #[test]
    fn nan_and_infinities_are_read_as_such() {
        for text in [
            "m NaN",
            "m nan",
            "m +Inf",
            "m -Inf",
            "m Inf",
            "m inf",
            "m infinity",
        ] {
            let v = only(text).value;
            assert!(v.is_nan() || v.is_infinite(), "{text}: {v}");
        }
        assert_eq!(only("m +Inf").value, f64::INFINITY);
        assert_eq!(only("m -Inf").value, f64::NEG_INFINITY);
    }

    #[test]
    fn labels_with_escapes_spaces_and_a_trailing_comma() {
        let s = only(r#"m{a="x",b="line\nbreak",c="q\"uote",d="back\\slash", e = "sp" ,} 2"#);
        assert_eq!(
            s.labels,
            vec![
                l("a", "x"),
                l("b", "line\nbreak"),
                l("c", "q\"uote"),
                l("d", "back\\slash"),
                l("e", "sp"),
            ]
        );
        assert_eq!(only(r#"m{} 1"#).labels, Vec::<(String, String)>::new());
        // a `}` and a `,` and a `#` inside a value are text
        let s = only(r##"m{a="}, # {"} 1"##);
        assert_eq!(s.labels, vec![l("a", "}, # {")]);
        // an unknown escape keeps the backslash
        assert_eq!(only(r#"m{a="x\ty"} 1"#).labels, vec![l("a", "x\\ty")]);
    }

    #[test]
    fn timestamps_exemplars_and_crlf() {
        assert_eq!(only("m 1 1700000000000").value, 1.0);
        assert_eq!(only("m 1 1700000000.5").value, 1.0);
        assert_eq!(only("m 1 # {trace=\"x\"} 0.5").value, 1.0);
        assert_eq!(
            only("m 1 1700000000 # {trace=\"x\"} 0.5 1700000001").value,
            1.0
        );
        let parsed = p("a 1\r\nb 2\r\n");
        assert_eq!(parsed.samples.len(), 2);
        assert_eq!(parsed.samples[1].name, "b");
    }

    #[test]
    fn comments_help_unit_and_blank_lines_are_not_samples() {
        let parsed = p("# HELP m the help text {with} braces 1\n# UNIT m seconds\n\n   \n# a plain comment\n#\n#nospace\nm 1\n");
        assert_eq!(parsed.samples.len(), 1);
        assert_eq!(parsed.stats.malformed, 0);
    }

    #[test]
    fn eof_stops_the_parse() {
        let parsed = p("a 1\n# EOF\nb 2\n");
        assert_eq!(parsed.samples.len(), 1);
        assert!(parsed.stats.eof_seen);
    }

    #[test]
    fn a_counter_in_both_formats() {
        // 0.0.4: the TYPE names the sample
        let parsed = p("# TYPE reqs_total counter\nreqs_total 5\n");
        assert_eq!(parsed.families[0].kind, FamilyKind::Counter);
        assert_eq!(
            (parsed.samples[0].part, parsed.samples[0].family),
            (Part::Value, 0)
        );
        // OpenMetrics: the family is without `_total`, the sample has it; `_created` is not a value
        let parsed = p("# TYPE reqs counter\nreqs_total 5\nreqs_created 1.7e9\n");
        assert_eq!(parsed.families.len(), 1);
        assert_eq!(parsed.samples[0].part, Part::Value);
        assert_eq!(parsed.samples[1].part, Part::Other);
    }

    #[test]
    fn a_histogram_is_one_family_with_bucket_sum_and_count() {
        let parsed = p("# TYPE lat histogram\nlat_bucket{le=\"0.1\"} 1\nlat_bucket{le=\"+Inf\"} 3\nlat_sum 0.9\nlat_count 3\n");
        assert_eq!(parsed.families.len(), 1);
        let parts: Vec<_> = parsed.samples.iter().map(|s| s.part).collect();
        assert_eq!(
            parts,
            vec![Part::Bucket, Part::Bucket, Part::Sum, Part::Count]
        );
        assert_eq!(parsed.samples[1].label("le"), Some("+Inf"));
    }

    #[test]
    fn a_summary_is_one_family_with_quantiles_sum_and_count() {
        let parsed = p("# TYPE rpc summary\nrpc{quantile=\"0.5\"} 2\nrpc{quantile=\"0.99\"} 9\nrpc_sum 100\nrpc_count 20\n");
        assert_eq!(parsed.families.len(), 1);
        let parts: Vec<_> = parsed.samples.iter().map(|s| s.part).collect();
        assert_eq!(
            parts,
            vec![Part::Quantile, Part::Quantile, Part::Sum, Part::Count]
        );
    }

    #[test]
    fn untyped_samples_and_a_suffix_that_is_just_a_name() {
        let parsed = p("x_count 4\nplain 1\n");
        assert_eq!(
            parsed.families.len(),
            2,
            "no TYPE: each name is its own family"
        );
        assert!(parsed.samples.iter().all(|s| s.part == Part::Value));
        // a `_sum` suffix on a gauge family is not a histogram part
        let parsed = p("# TYPE g gauge\ng_sum 1\n");
        assert_eq!(parsed.families.len(), 2);
    }

    #[test]
    fn a_type_line_after_the_samples_does_not_move_them() {
        let parsed = p("m 1\n# TYPE m gauge\n");
        assert_eq!(parsed.samples.len(), 1);
        assert_eq!(parsed.families[0].kind, FamilyKind::Gauge);
    }

    #[test]
    fn malformed_lines_are_skipped_and_counted() {
        let bad = [
            "1abc 1",
            "m",
            "m{a=1} 1",
            "m{a=\"x} 1",
            "m{a=\"x\" b=\"y\"} 1",
            "m{=\"x\"} 1",
            "m{a=\"x\"",
            "m notanumber",
            "m 1 notatimestamp",
            "m 1 2 3",
            "m{a=\"x\"}1x",
            "{a=\"b\"} 1",
            "m{\"quoted.name\"} 1",
            "m 0x10",
            "m 1_000",
        ];
        for line in bad {
            let parsed = p(&format!("{line}\nok 1\n"));
            assert_eq!(parsed.samples.len(), 1, "{line}: {:?}", parsed.samples);
            assert_eq!(parsed.stats.malformed, 1, "{line}");
        }
    }

    #[test]
    fn a_huge_line_is_skipped_not_read() {
        let mut text = format!("m{{a=\"{}\"}} 1\nok 2\n", "x".repeat(1_000_000));
        let parsed = p(&text);
        assert_eq!(parsed.samples.len(), 1);
        assert_eq!(parsed.stats.too_long, 1);
        text = format!("m {}\nok 2\n", "9".repeat(20_000));
        assert_eq!(p(&text).stats.too_long, 1);
    }

    #[test]
    fn the_sample_cap_holds_and_the_rest_is_counted() {
        let text: String = (0..50).map(|i| format!("m{{n=\"{i}\"}} {i}\n")).collect();
        let limits = Limits {
            max_samples: 10,
            ..Limits::default()
        };
        let parsed = parse(text.as_bytes(), &limits);
        assert_eq!(
            (parsed.samples.len(), parsed.stats.samples_dropped),
            (10, 40)
        );
    }

    #[test]
    fn too_many_labels_make_the_line_malformed() {
        let labels: String = (0..70).map(|i| format!("l{i}=\"v\",")).collect();
        let parsed = p(&format!("m{{{labels}}} 1\n"));
        assert_eq!((parsed.samples.len(), parsed.stats.malformed), (0, 1));
    }

    #[test]
    fn binary_truncated_and_unicode_input_never_panics() {
        let mut bytes: Vec<u8> = (0..=255u8).cycle().take(5000).collect();
        let parsed = parse(&bytes, &Limits::default());
        assert!(parsed.samples.is_empty());
        bytes = b"m{a=\"\xff\xfe\"} 1\nok 1\n".to_vec();
        assert_eq!(parse(&bytes, &Limits::default()).samples.len(), 2);
        // cut at every byte of a real exposition: never a panic
        let full = "# TYPE h histogram\nh_bucket{le=\"1\",path=\"/日本語\"} 1 1700000000 # {a=\"b\"} 1\nh_sum 2\nh_count 3\n# EOF\n";
        for cut in 0..full.len() {
            let _ = parse(&full.as_bytes()[..cut], &Limits::default());
        }
        let s = only("m{k=\"значение 日本\"} 1");
        assert_eq!(s.labels, vec![l("k", "значение 日本")]);
        assert!(p("").samples.is_empty());
        assert!(p("\n\n\n").samples.is_empty());
    }

    #[test]
    fn selector_parse_table() {
        let s = parse_selector("http_requests_total").unwrap();
        assert_eq!(
            (s.name.as_str(), s.part, s.matchers.len()),
            ("http_requests_total", Part::Value, 0)
        );
        let s = parse_selector(r#"lat{path="/a", code!="500"}::sum"#).unwrap();
        assert_eq!(s.part, Part::Sum);
        assert_eq!(
            s.matchers,
            vec![
                Matcher {
                    label: "path".into(),
                    equal: true,
                    value: "/a".into()
                },
                Matcher {
                    label: "code".into(),
                    equal: false,
                    value: "500".into()
                },
            ]
        );
        for bad in [
            "",
            "1bad",
            "a{",
            "a{b}",
            "a{b=c}",
            "a{b=\"c\" d=\"e\"}",
            "a::nope",
            "a{b=\"c}",
            "a b",
            "a{1x=\"y\"}",
        ] {
            assert!(parse_selector(bad).is_err(), "{bad}");
        }
        let many: String = (0..9).map(|i| format!("l{i}=\"v\",")).collect();
        assert!(parse_selector(&format!("a{{{many}}}")).is_err());
        // a `::` inside a matcher value is text, not a part
        let s = parse_selector(r#"a{p="x::sum"}"#).unwrap();
        assert_eq!(
            (s.part, s.matchers[0].value.as_str()),
            (Part::Value, "x::sum")
        );
    }

    #[test]
    fn a_selector_matches_by_family_or_sample_name_part_and_labels() {
        let parsed = p("# TYPE reqs counter\nreqs_total{code=\"200\"} 5\nreqs_total{code=\"500\"} 1\n# TYPE lat histogram\nlat_sum 3\nlat_count 2\n");
        let hits = |expr: &str| -> usize {
            let sel = parse_selector(expr).unwrap();
            parsed
                .samples
                .iter()
                .filter(|s| sel.matches(&parsed.families[s.family], s))
                .count()
        };
        assert_eq!(hits("reqs"), 2, "by the family name");
        assert_eq!(hits("reqs_total"), 2, "by the sample name");
        assert_eq!(hits(r#"reqs_total{code="200"}"#), 1);
        assert_eq!(hits(r#"reqs_total{code!="200"}"#), 1);
        assert_eq!(
            hits(r#"reqs_total{nolabel=""}"#),
            2,
            "an absent label is the empty string"
        );
        assert_eq!(hits(r#"reqs_total{nolabel!=""}"#), 0);
        assert_eq!(hits("lat"), 0, "a histogram has no value part");
        assert_eq!(hits("lat::sum"), 1);
        assert_eq!(hits("lat::count"), 1);
        assert_eq!(hits("lat::bucket"), 0);
        assert_eq!(hits("missing"), 0);
    }

    #[test]
    fn the_index_finds_a_sample_by_either_name() {
        let parsed = p("# TYPE reqs counter\nreqs_total 5\n");
        let index = parsed.index();
        assert_eq!(index.get("reqs"), Some(&vec![0]));
        assert_eq!(index.get("reqs_total"), Some(&vec![0]));
    }
}
