//! Path globs of the layer map: `*` and `?` inside one path segment, `**` for any number of segments.

pub fn matches(pattern: &str, path: &str) -> bool {
    let pattern: Vec<&str> = pattern.split('/').collect();
    let path: Vec<&str> = path.split('/').collect();
    segments(&pattern, &path)
}

fn segments(pattern: &[&str], path: &[&str]) -> bool {
    match pattern.first() {
        None => path.is_empty(),
        Some(&"**") => (0..=path.len()).any(|skip| segments(&pattern[1..], &path[skip..])),
        Some(head) => {
            !path.is_empty()
                && wildcard(head.as_bytes(), path[0].as_bytes())
                && segments(&pattern[1..], &path[1..])
        }
    }
}

fn wildcard(pattern: &[u8], text: &[u8]) -> bool {
    match (pattern.first(), text.first()) {
        (None, None) => true,
        (Some(b'*'), _) => {
            wildcard(&pattern[1..], text) || (!text.is_empty() && wildcard(pattern, &text[1..]))
        }
        (Some(b'?'), Some(_)) => wildcard(&pattern[1..], &text[1..]),
        (Some(a), Some(b)) if a == b => wildcard(&pattern[1..], &text[1..]),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::matches;

    #[test]
    fn globs() {
        assert!(matches("a/b/c.rs", "a/b/c.rs"));
        assert!(!matches("a/b/c.rs", "a/b/d.rs"));
        assert!(matches("a/*.rs", "a/x.rs"));
        assert!(!matches("a/*.rs", "a/b/x.rs"));
        assert!(matches("a/**", "a/b/c/d.rs"));
        assert!(matches("a/**/x.rs", "a/x.rs"));
        assert!(matches("a/**/x.rs", "a/b/c/x.rs"));
        assert!(matches("a/x?.rs", "a/xy.rs"));
        assert!(!matches("a/x?.rs", "a/x.rs"));
        assert!(matches("a/alert_eval*", "a/alert_eval.rs"));
        assert!(matches("a/alert_eval*", "a/alert_eval"));
    }
}
