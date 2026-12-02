//! Names, keys and label values of the declarative collectors (VEZHA-208 S2): what may stand in a
//! metric key and a label, and what is done to text that does not come from the definition (a label
//! value in a scraped line, a statsd stat name). The caps are the ones the backend enforces at ingest
//! (`telemetry_ingest.rs`: key 256 bytes, 32 labels, label name 128 bytes, label value 4096 bytes): a
//! collector that emits inside them is never dropped whole by the backend. The value cap here is
//! smaller (256), because a label value is text a remote service chose.

/// The longest metric key, in bytes (the ingest cap).
pub const MAX_KEY_BYTES: usize = 256;
/// The most labels of one point, the collector's own `instance` label included (the ingest cap).
pub const MAX_LABELS: usize = 32;
/// The longest label name, in bytes (the ingest cap).
pub const MAX_LABEL_KEY_BYTES: usize = 128;
/// The longest label value this engine emits, in bytes (the ingest cap is 4096).
pub const MAX_LABEL_VALUE_BYTES: usize = 256;
/// The longest definition id and metric name.
pub const MAX_ID_LEN: usize = 48;
pub const MAX_METRIC_NAME_LEN: usize = 64;
/// The label every point carries: the id of the collector instance (the key of the `[collectors.<id>]`
/// table), so that two instances of one definition stay apart under one key.
pub const INSTANCE_LABEL: &str = "instance";

/// `[a-z][a-z0-9_]{0,47}`: a definition id and a collector instance id.
pub fn valid_id(s: &str) -> bool {
    lower_snake(s, MAX_ID_LEN)
}

/// `[a-z][a-z0-9_]{0,63}`: a metric name inside a definition.
pub fn valid_metric_name(s: &str) -> bool {
    lower_snake(s, MAX_METRIC_NAME_LEN)
}

fn lower_snake(s: &str, max: usize) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some('a'..='z'))
        && s.len() <= max
        && chars.all(|c| matches!(c, 'a'..='z' | '0'..='9' | '_'))
}

/// `[a-zA-Z_][a-zA-Z0-9_]{0,127}`: the name of a label a definition asks for (the Prometheus rule).
pub fn valid_label_name(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some('a'..='z' | 'A'..='Z' | '_'))
        && s.len() <= MAX_LABEL_KEY_BYTES
        && chars.all(|c| matches!(c, 'a'..='z' | 'A'..='Z' | '0'..='9' | '_'))
}

/// Words that mark a name as the carrier of a credential or of a request header. A label (or the name
/// in the path that gives a label) that contains one is refused in a definition (VEZHA-208 S2 QA F-12,
/// decided in S3): a target that echoes the headers it was sent (an `Authorization`, a cookie) into the
/// labels of a metric would put the operator's token into the metric store, and an allow-list of labels
/// must not be able to ask for it. Compared on the lower-cased name with `-` and `.` read as `_`.
const SECRET_NAME_WORDS: &[&str] = &[
    "authoriz",
    "authenticat",
    "cookie",
    "token",
    "secret",
    "passw",
    "passwd",
    "credential",
    "apikey",
    "api_key",
    "bearer",
    "private_key",
    "session_id",
    "sessionid",
    "jwt",
    "signature",
    "x_csrf",
    "x_auth",
    "x_api",
];

/// Prefixes of a name that is a request or response header as a metric label.
const HEADER_NAME_PREFIXES: &[&str] = &[
    "header",
    "headers",
    "http_header",
    "http_headers",
    "req_header",
    "request_header",
    "response_header",
    "hdr",
];

/// True for a label name (or a path segment) that a definition may not select because it names a
/// credential or a header (see [`SECRET_NAME_WORDS`]).
pub fn is_secret_or_header_name(name: &str) -> bool {
    let n: String = name
        .chars()
        .map(|c| match c {
            '-' | '.' => '_',
            c => c.to_ascii_lowercase(),
        })
        .collect();
    SECRET_NAME_WORDS.iter().any(|w| n.contains(w))
        || HEADER_NAME_PREFIXES
            .iter()
            .any(|p| n == *p || n.starts_with(&format!("{p}_")))
}

/// The metric key of a definition's metric: `app.<definition id>.<name>`.
pub fn metric_key(definition_id: &str, name: &str) -> String {
    format!("app.{definition_id}.{name}")
}

/// Text from outside made into a name part: lower case ASCII letters, digits and `_`; every other
/// character (a dot, a space, a control character, any non-ASCII character) becomes `_`, runs of `_`
/// collapse, the ends are trimmed, a leading digit gets a `_` in front, and the result is at most
/// `max` bytes. Empty input gives `_`.
pub fn sanitize_part(s: &str, max: usize) -> String {
    let mut out = String::new();
    let mut last_underscore = true; // trims a leading run
    for c in s.chars() {
        let mapped = match c {
            'a'..='z' | '0'..='9' => c,
            'A'..='Z' => c.to_ascii_lowercase(),
            _ => '_',
        };
        if mapped == '_' {
            if !last_underscore {
                out.push('_');
            }
            last_underscore = true;
        } else {
            out.push(mapped);
            last_underscore = false;
        }
        if out.len() >= max {
            break;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        return "_".to_string();
    }
    if out.as_bytes()[0].is_ascii_digit() {
        out.insert(0, '_');
    }
    out.truncate(max);
    out
}

/// A label name from outside, made safe: [`sanitize_part`] (so `[a-z0-9_]`, never empty), at most 128 bytes.
pub fn sanitize_label_key(s: &str) -> String {
    sanitize_part(s, MAX_LABEL_KEY_BYTES)
}

/// A label value from outside, made safe: control characters and the invisible direction and
/// zero-width characters become `_`, the text is cut at `max` bytes on a character boundary. The text
/// is otherwise kept (it is what the service called the thing).
pub fn sanitize_label_value(s: &str, max: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max));
    for c in s.chars() {
        let c = if is_unsafe_char(c) { '_' } else { c };
        if out.len() + c.len_utf8() > max {
            break;
        }
        out.push(c);
    }
    out
}

fn is_unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_and_metric_names_follow_the_charset() {
        for ok in ["a", "nginx", "my_app_2", "a".repeat(48).as_str()] {
            assert!(valid_id(ok), "{ok}");
        }
        for bad in [
            "",
            "A",
            "1a",
            "_a",
            "a-b",
            "a.b",
            "a b",
            "é",
            "a\0",
            "a".repeat(49).as_str(),
        ] {
            assert!(!valid_id(bad), "{bad:?}");
        }
        assert!(valid_metric_name(&"m".repeat(64)));
        assert!(!valid_metric_name(&"m".repeat(65)));
        assert!(!valid_metric_name("Up"));
    }

    #[test]
    fn label_names_follow_the_prometheus_rule() {
        for ok in ["a", "A", "_x", "le", "http_code2"] {
            assert!(valid_label_name(ok), "{ok}");
        }
        for bad in ["", "2a", "a-b", "a.b", "a b", "é", "a".repeat(129).as_str()] {
            assert!(!valid_label_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn the_key_is_namespaced_under_app_and_the_definition_id() {
        assert_eq!(metric_key("nginx", "requests"), "app.nginx.requests");
    }

    #[test]
    fn sanitize_part_table() {
        let cases = [
            ("My.Stat-Name", "my_stat_name"),
            ("  spaced  out  ", "spaced_out"),
            ("9lives", "_9lives"),
            ("", "_"),
            ("...", "_"),
            ("a__b", "a_b"),
            ("tab\tnew\nline\0nul", "tab_new_line_nul"),
            ("Ünïcödé", "n_c_d"),
            ("日本語", "_"),
            ("UPPER", "upper"),
        ];
        for (input, want) in cases {
            assert_eq!(sanitize_part(input, 64), want, "{input:?}");
        }
    }

    #[test]
    fn sanitize_part_is_bounded_and_idempotent() {
        let long = "ab".repeat(500);
        let once = sanitize_part(&long, 64);
        assert!(once.len() <= 64);
        assert_eq!(sanitize_part(&once, 64), once);
        assert!(sanitize_part("9".repeat(100).as_str(), 10).len() <= 10);
    }

    #[test]
    fn a_label_value_loses_control_and_direction_characters_and_is_cut_on_a_boundary() {
        assert_eq!(
            sanitize_label_value("a\nb\0c\u{202E}d\u{200B}", 64),
            "a_b_c_d_"
        );
        // 'é' is two bytes: a cut of 3 keeps "aé" (3 bytes), a cut of 2 keeps "a"
        assert_eq!(sanitize_label_value("aéb", 3), "aé");
        assert_eq!(sanitize_label_value("aéb", 2), "a");
        assert_eq!(sanitize_label_value(&"x".repeat(1000), 256).len(), 256);
        assert_eq!(sanitize_label_value("кириллица 日本", 64), "кириллица 日本");
    }

    #[test]
    fn a_sanitised_label_key_is_always_a_valid_label_name_or_underscore() {
        for s in ["", "9", "a b", "é", "a-b", "\0", "z".repeat(500).as_str()] {
            let k = sanitize_label_key(s);
            assert!(valid_label_name(&k), "{s:?} -> {k:?}");
        }
    }
}
