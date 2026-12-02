//! The regular expressions of the `log_parse` and `file_parse` sources (VEZHA-208 S2): compiled under
//! limits, so that a definition cannot make the agent spend unbounded time or memory.
//!
//! The `regex` crate is the engine: a finite automaton, linear time in the input for every pattern,
//! no backreferences and no look-around (a pattern that uses them does not compile), which is what
//! makes a pattern from a definition safe to run on a line a stranger wrote (no catastrophic
//! backtracking: the ReDoS class does not exist here). On top of that:
//!
//! * a pattern is at most 1024 characters;
//! * the compiled program is at most 512 KiB (`size_limit`: a repetition of a large class such as
//!   `(\w{100}){100}` is refused at compile time), the lazy DFA cache at most 2 MiB, nesting depth 32;
//! * a line is at most `MAX_LINE_BYTES` long before it is matched (longer lines are skipped and
//!   counted by the source);
//! * at most 64 patterns per definition.

use regex::{Regex, RegexBuilder};

pub const MAX_PATTERN_CHARS: usize = 1024;
pub const SIZE_LIMIT: usize = 512 * 1024;
pub const DFA_SIZE_LIMIT: usize = 2 * 1024 * 1024;
pub const NEST_LIMIT: u32 = 32;
pub const MAX_PATTERNS: usize = 64;
/// The longest line a pattern is run on.
pub const MAX_LINE_BYTES: usize = 16 * 1024;

pub fn compile(pattern: &str) -> Result<Regex, String> {
    if pattern.chars().count() > MAX_PATTERN_CHARS {
        return Err("the pattern is too long".into());
    }
    RegexBuilder::new(pattern)
        .size_limit(SIZE_LIMIT)
        .dfa_size_limit(DFA_SIZE_LIMIT)
        .nest_limit(NEST_LIMIT)
        .build()
        .map_err(|e| match e {
            regex::Error::CompiledTooBig(_) => "the pattern is too large when compiled".to_string(),
            // the syntax error text quotes the pattern: keep only the class
            _ => "the pattern is not a valid regular expression (no backreferences or look-around)"
                .to_string(),
        })
}

/// The most a pattern of a pack may take on [`COST_PROBE_BYTES`] of text (S2 QA F-11: the regex engine
/// is linear in the input but its constant is the size of the compiled program, and `[a-z]{1000}{2,}x`
/// costs 1.2 s a 16 KiB line in a release build while being inside every size limit).
///
/// S4a QA: the limit depends on the build. The 100 ms were calibrated in the test build (opt-level 0 of the
/// `regex` crate), where `[a-z]{1000}{2,}x` takes 250 ms or more for 4 KiB; in the RELEASE build the agent
/// ships as, the same pattern takes about 98 ms (25 s for a MiB of letters) and was ACCEPTED by the gate that
/// was written to refuse it (measured: `a_pattern_that_is_slow_on_a_page_is_refused_in_a_pack...` failed 3 of
/// 3 runs in a release test build). An ordinary pattern takes 0.01 to 0.3 ms for the same text in a release
/// build, so 12 ms there is 40x over an ordinary pattern and 8x under the slow one.
pub const COST_LIMIT: std::time::Duration = if cfg!(debug_assertions) {
    std::time::Duration::from_millis(100)
} else {
    std::time::Duration::from_millis(12)
};
pub const COST_PROBE_BYTES: usize = 4096;

/// Time `re` on a line of letters and on a line of digits and blanks, each [`COST_PROBE_BYTES`] long (the
/// shapes that keep the most automaton states alive); `true` = within [`COST_LIMIT`] on both. A text is
/// tried up to three times and passes with its first run inside the limit: a stall of a loaded host (a
/// descheduled thread) delays one run and not three, a pattern that is slow IS slow every time.
pub fn cost_is_acceptable(re: &Regex) -> bool {
    let letters = "a".repeat(COST_PROBE_BYTES);
    let mixed = "a1 b2 ".repeat(COST_PROBE_BYTES / 6 + 1);
    [letters.as_str(), mixed.as_str()].iter().all(|text| {
        (0..3).any(|_| {
            let started = std::time::Instant::now();
            let _ = re.captures_iter(text).take(1000).count();
            started.elapsed() <= COST_LIMIT
        })
    })
}

/// The names of the named capture groups of `re`.
pub fn group_names(re: &Regex) -> Vec<String> {
    re.capture_names().flatten().map(str::to_string).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_patterns_compile() {
        for ok in [
            r"^(?P<ip>\S+) .* (?P<status>\d{3}) \d+$",
            r"ERROR|WARN",
            r"(?-u)\bfoo\b",
            r"MemTotal:\s+(?P<value>\d+) kB",
        ] {
            assert!(compile(ok).is_ok(), "{ok}");
        }
    }

    #[test]
    fn backreferences_and_lookaround_do_not_compile() {
        for bad in [r"(a)\1", r"(?=a)b", r"(?!a)b", r"(?<=a)b", r"(?<!a)b"] {
            assert!(compile(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_classic_catastrophic_patterns_run_in_linear_time() {
        // (a+)+$ on a long run of a's followed by b: exponential in a backtracking engine
        let re = compile(r"^(a+)+$").unwrap();
        let input = format!("{}b", "a".repeat(200_000));
        let started = std::time::Instant::now();
        assert!(!re.is_match(&input));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        let re = compile(r"(x+x+)+y").unwrap();
        let input = "x".repeat(100_000);
        let started = std::time::Instant::now();
        assert!(!re.is_match(&input));
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn a_pattern_that_compiles_too_large_is_refused() {
        assert!(compile(r"(\w{100}){100}").is_err());
        assert!(compile(r"\p{L}{1000}").is_err());
    }

    #[test]
    fn a_too_long_or_too_deep_pattern_is_refused() {
        assert!(compile(&"a".repeat(MAX_PATTERN_CHARS + 1)).is_err());
        assert!(compile(&"a".repeat(MAX_PATTERN_CHARS)).is_ok());
        let nested = format!("{}a{}", "(".repeat(100), ")".repeat(100));
        assert!(compile(&nested).is_err());
    }

    #[test]
    fn the_error_text_does_not_quote_the_pattern() {
        let e = compile(r"secret-token-(").unwrap_err();
        assert!(!e.contains("secret"), "{e}");
    }

    #[test]
    fn group_names_lists_the_named_groups_only() {
        let re = compile(r"(?P<a>x)(y)(?P<b>z)").unwrap();
        assert_eq!(group_names(&re), vec!["a".to_string(), "b".to_string()]);
    }
}
