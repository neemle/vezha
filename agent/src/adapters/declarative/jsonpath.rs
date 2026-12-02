//! The restricted path expression of the `http_json` source (VEZHA-208 S2).
//!
//! ```text
//! $                      the document
//! $.a.b                  member names (letters, digits, `_`, `-`)
//! $['a b']  $["a"]       a quoted member name (`\'`, `\"` and `\\` escape)
//! $.list[0]              an array element (index up to 1_000_000)
//! $.list[*]  $.map.*     every element of an array / every member of an object (at most ONE wildcard)
//! ```
//!
//! That is all. There are no filters, no scripts, no recursive descent, no functions: an expression
//! is data that selects, never code that runs. An expression is at most 256 bytes and 16 segments
//! long; the document it is evaluated on is bounded by the response cap and by the depth limit of the
//! JSON parser (128), so evaluation is linear in the document and the stack stays flat (the walk is a
//! loop over the segments, not a recursion on the document).
//!
//! A wildcard makes a SELECTION of several values; each carries the key it was found under (the index
//! of an element, the name of a member), which a label can take (`@key`) or which fixes the same
//! position of another expression (a label path that also has the wildcard is read at that key).

use serde_json::Value;

pub const MAX_PATH_BYTES: usize = 256;
pub const MAX_SEGMENTS: usize = 16;
pub const MAX_INDEX: usize = 1_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Segment {
    Name(String),
    Index(usize),
    Wildcard,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Path {
    segments: Vec<Segment>,
}

/// The key a wildcard matched under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WildKey {
    Index(usize),
    Name(String),
}

impl WildKey {
    pub fn text(&self) -> String {
        match self {
            WildKey::Index(i) => i.to_string(),
            WildKey::Name(n) => n.clone(),
        }
    }
}

/// One selected value and the key of the wildcard it came under (none when the path has no wildcard).
#[derive(Debug, PartialEq)]
pub struct Selected<'a> {
    pub key: Option<WildKey>,
    pub value: &'a Value,
}

impl Path {
    pub fn parse(text: &str) -> Result<Path, String> {
        if text.len() > MAX_PATH_BYTES {
            return Err("the path is too long".into());
        }
        let bytes = text.as_bytes();
        if bytes.first() != Some(&b'$') {
            return Err("the path must start with $".into());
        }
        let mut segments = Vec::new();
        let mut i = 1;
        while i < bytes.len() {
            match bytes[i] {
                b'.' => {
                    i += 1;
                    if bytes.get(i) == Some(&b'.') {
                        return Err("recursive descent (..) is not supported".into());
                    }
                    if bytes.get(i) == Some(&b'*') {
                        segments.push(Segment::Wildcard);
                        i += 1;
                        continue;
                    }
                    let start = i;
                    while i < bytes.len()
                        && (bytes[i].is_ascii_alphanumeric()
                            || bytes[i] == b'_'
                            || bytes[i] == b'-')
                    {
                        i += 1;
                    }
                    if i == start {
                        return Err("a member name is expected after the dot".into());
                    }
                    segments.push(Segment::Name(text[start..i].to_string()));
                }
                b'[' => {
                    i += 1;
                    match bytes.get(i) {
                        Some(b'*') => {
                            i += 1;
                            expect_close(bytes, &mut i)?;
                            segments.push(Segment::Wildcard);
                        }
                        Some(q @ (b'\'' | b'"')) => {
                            let quote = *q;
                            i += 1;
                            let mut name = Vec::new();
                            loop {
                                match bytes.get(i) {
                                    None => return Err("an unterminated quoted name".into()),
                                    Some(b'\\') => match bytes.get(i + 1) {
                                        Some(c @ (b'\'' | b'"' | b'\\')) => {
                                            name.push(*c);
                                            i += 2;
                                        }
                                        _ => {
                                            return Err("an unknown escape in a quoted name".into())
                                        }
                                    },
                                    Some(c) if *c == quote => {
                                        i += 1;
                                        break;
                                    }
                                    Some(c) => {
                                        name.push(*c);
                                        i += 1;
                                    }
                                }
                            }
                            expect_close(bytes, &mut i)?;
                            let name = String::from_utf8(name)
                                .map_err(|_| "a quoted name is not valid UTF-8".to_string())?;
                            segments.push(Segment::Name(name));
                        }
                        Some(d) if d.is_ascii_digit() => {
                            let start = i;
                            while i < bytes.len() && bytes[i].is_ascii_digit() {
                                i += 1;
                            }
                            let n: usize = text[start..i]
                                .parse()
                                .map_err(|_| "the index is too large".to_string())?;
                            if n > MAX_INDEX {
                                return Err("the index is too large".into());
                            }
                            expect_close(bytes, &mut i)?;
                            segments.push(Segment::Index(n));
                        }
                        _ => return Err("an index, a quoted name or * is expected in []".into()),
                    }
                }
                _ => return Err("unexpected character in the path".into()),
            }
            if segments.len() > MAX_SEGMENTS {
                return Err("the path has too many segments".into());
            }
        }
        if segments.iter().filter(|s| **s == Segment::Wildcard).count() > 1 {
            return Err("at most one wildcard is allowed".into());
        }
        Ok(Path { segments })
    }

    pub fn has_wildcard(&self) -> bool {
        self.segments.contains(&Segment::Wildcard)
    }

    /// Every value the path selects in `root`, in document order (array order; object members in the
    /// order of the parsed map, which is sorted by name), at most `limit` of them.
    pub fn select<'a>(&self, root: &'a Value, limit: usize) -> Vec<Selected<'a>> {
        let mut current: Vec<(Option<WildKey>, &Value)> = vec![(None, root)];
        for segment in &self.segments {
            let mut next = Vec::new();
            for (key, value) in current {
                match segment {
                    Segment::Name(n) => {
                        if let Some(v) = value.as_object().and_then(|o| o.get(n)) {
                            next.push((key, v));
                        }
                    }
                    Segment::Index(i) => {
                        if let Some(v) = value.as_array().and_then(|a| a.get(*i)) {
                            next.push((key, v));
                        }
                    }
                    Segment::Wildcard => match value {
                        Value::Array(items) => {
                            for (i, v) in items.iter().enumerate() {
                                if next.len() >= limit {
                                    break;
                                }
                                next.push((Some(WildKey::Index(i)), v));
                            }
                        }
                        Value::Object(map) => {
                            for (k, v) in map {
                                if next.len() >= limit {
                                    break;
                                }
                                next.push((Some(WildKey::Name(k.clone())), v));
                            }
                        }
                        _ => {}
                    },
                }
            }
            current = next;
            if current.is_empty() {
                break;
            }
        }
        current
            .into_iter()
            .take(limit)
            .map(|(key, value)| Selected { key, value })
            .collect()
    }

    /// The one value the path selects when the wildcard (if any) is fixed to `at`.
    pub fn select_at<'a>(&self, root: &'a Value, at: Option<&WildKey>) -> Option<&'a Value> {
        let mut value = root;
        for segment in &self.segments {
            value = match segment {
                Segment::Name(n) => value.as_object()?.get(n)?,
                Segment::Index(i) => value.as_array()?.get(*i)?,
                Segment::Wildcard => match (value, at?) {
                    (Value::Array(items), WildKey::Index(i)) => items.get(*i)?,
                    (Value::Object(map), WildKey::Name(k)) => map.get(k)?,
                    _ => return None,
                },
            };
        }
        Some(value)
    }
}

fn expect_close(bytes: &[u8], i: &mut usize) -> Result<(), String> {
    if bytes.get(*i) == Some(&b']') {
        *i += 1;
        Ok(())
    } else {
        Err("a ] is expected".into())
    }
}

/// A selected JSON value as a number: a number as it is, a boolean as 0 or 1, a string that is a
/// finite decimal number as that number; anything else (null, an object, an array, text) has no value.
pub fn as_number(value: &Value) -> Option<f64> {
    match value {
        Value::Number(n) => n.as_f64().filter(|f| f.is_finite()),
        Value::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
        Value::String(s) => s.trim().parse::<f64>().ok().filter(|f| f.is_finite()),
        _ => None,
    }
}

/// A selected JSON value as label text: a string as it is, a number or boolean as written; anything
/// else has none.
pub fn as_text(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sel(path: &str, doc: &Value) -> Vec<Option<f64>> {
        Path::parse(path)
            .unwrap()
            .select(doc, 100)
            .iter()
            .map(|s| as_number(s.value))
            .collect()
    }

    #[test]
    fn parse_accepts_the_grammar() {
        for ok in [
            "$",
            "$.a",
            "$.a.b-c.d_e",
            "$['a b']",
            "$[\"a\"].b",
            "$.l[0]",
            "$.l[*].x",
            "$.m.*",
            "$['it\\'s']",
            "$.a[1][2]",
        ] {
            assert!(Path::parse(ok).is_ok(), "{ok}: {:?}", Path::parse(ok));
        }
    }

    #[test]
    fn parse_refuses_everything_else() {
        let long = format!("$.{}", "a".repeat(300));
        let deep = format!("${}", ".a".repeat(17));
        for bad in [
            "",
            "a.b",
            "$.",
            "$..a",
            "$.a[",
            "$.a[?(@.x>1)]",
            "$.a[-1]",
            "$.a[1:2]",
            "$.a[1,2]",
            "$['a",
            "$['a\\n']",
            "$.a b",
            "$.l[*].m[*]",
            "$.*.*",
            "$.a[99999999999999999999]",
            "$.a[1000001]",
            "$.a()",
            "$.a;rm -rf /",
            long.as_str(),
            deep.as_str(),
        ] {
            assert!(Path::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn selection_by_name_index_and_wildcard() {
        let doc = json!({"a": {"b": 1.5}, "l": [10, 20, 30], "m": {"x": 1, "y": 2}});
        assert_eq!(sel("$.a.b", &doc), vec![Some(1.5)]);
        assert_eq!(sel("$.l[1]", &doc), vec![Some(20.0)]);
        assert_eq!(
            sel("$.l[*]", &doc),
            vec![Some(10.0), Some(20.0), Some(30.0)]
        );
        assert_eq!(sel("$.m.*", &doc), vec![Some(1.0), Some(2.0)]);
        assert_eq!(sel("$.l[9]", &doc), Vec::<Option<f64>>::new());
        assert_eq!(sel("$.nope.x", &doc), Vec::<Option<f64>>::new());
        assert_eq!(sel("$.a.b.c", &doc), Vec::<Option<f64>>::new());
    }

    #[test]
    fn a_wildcard_carries_its_key_and_fixes_a_sibling_path() {
        let doc = json!({"pools": [{"name": "a", "n": 1}, {"name": "b", "n": 2}]});
        let value = Path::parse("$.pools[*].n").unwrap();
        let name = Path::parse("$.pools[*].name").unwrap();
        let picked = value.select(&doc, 10);
        assert_eq!(picked.len(), 2);
        assert_eq!(picked[1].key, Some(WildKey::Index(1)));
        let label = name
            .select_at(&doc, picked[1].key.as_ref())
            .and_then(as_text);
        assert_eq!(label.as_deref(), Some("b"));
        // a path without the wildcard ignores the key
        let top = Path::parse("$.pools[0].name").unwrap();
        assert_eq!(
            top.select_at(&doc, None).and_then(as_text).as_deref(),
            Some("a")
        );
        // an object wildcard: the key is the member name
        let doc = json!({"m": {"x": 1}});
        let p = Path::parse("$.m.*").unwrap();
        assert_eq!(p.select(&doc, 10)[0].key.as_ref().unwrap().text(), "x");
    }

    #[test]
    fn the_selection_is_bounded() {
        let doc = json!({"l": (0..1000).collect::<Vec<_>>()});
        assert_eq!(Path::parse("$.l[*]").unwrap().select(&doc, 7).len(), 7);
    }

    #[test]
    fn a_member_called_like_a_wildcard_is_reachable_only_by_quotes() {
        let doc = json!({"*": 3, "a": 4});
        assert_eq!(sel("$['*']", &doc), vec![Some(3.0)]);
    }

    #[test]
    fn as_number_table() {
        assert_eq!(as_number(&json!(3)), Some(3.0));
        assert_eq!(as_number(&json!(-2.5)), Some(-2.5));
        assert_eq!(as_number(&json!(true)), Some(1.0));
        assert_eq!(as_number(&json!(false)), Some(0.0));
        assert_eq!(as_number(&json!(" 42 ")), Some(42.0));
        assert_eq!(as_number(&json!("NaN")), None);
        assert_eq!(as_number(&json!("inf")), None);
        assert_eq!(as_number(&json!("abc")), None);
        assert_eq!(as_number(&json!(null)), None);
        assert_eq!(as_number(&json!({})), None);
        assert_eq!(as_number(&json!([1])), None);
    }

    #[test]
    fn as_text_table() {
        assert_eq!(as_text(&json!("x")).as_deref(), Some("x"));
        assert_eq!(as_text(&json!(7)).as_deref(), Some("7"));
        assert_eq!(as_text(&json!(true)).as_deref(), Some("true"));
        assert_eq!(as_text(&json!(null)), None);
        assert_eq!(as_text(&json!([1])), None);
    }

    /// Hostile documents: a very deep one is refused by the JSON parser (its recursion limit), never
    /// walked; a wide one is bounded by the limit of the selection.
    #[test]
    fn a_deeply_nested_document_is_refused_by_the_parser_not_walked() {
        let deep = format!("{}1{}", "[".repeat(100_000), "]".repeat(100_000));
        assert!(serde_json::from_str::<Value>(&deep).is_err());
        let ok_depth = format!("{}1{}", "[".repeat(100), "]".repeat(100));
        let doc: Value = serde_json::from_str(&ok_depth).unwrap();
        assert!(Path::parse("$[0][0]").unwrap().select(&doc, 10).len() == 1);
    }
}
