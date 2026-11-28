//! VEZHA-34 D4 QA (independent, plain tier): a DIFFERENTIAL test of every rule D4 moved into `vezha-domain`. The `old` module
//! below holds the bodies of the rules AS THEY STOOD at `f4326ff5` (before the move: `http/support.rs`, `http/server_ops.rs`,
//! `http/access.rs`, `client_ip.rs`, `ip_stick.rs`, `owner_standing.rs`, `incident_visibility.rs`), copied from that commit and
//! changed in nothing but the module paths. The tests run the old body and the new code (the domain function, the backend's
//! `validate_*` wrapper that maps the domain's refusal through `impl From<ValidationError> for ApiError`) over generated
//! inputs (a fixed-seed generator: unicode, whitespace, case, empty, huge, NUL, control characters, the edge of every limit)
//! and compare the answers exactly: the verdict and, for a refusal, the status, the JSON code, the message text and the
//! `Retry-After` the answer computes. The oracle is code, not a table written from the new code, so a variant mapped to a
//! wrong code or text, a flipped bound or a moved comparison shows up as a counter-example with the input printed.

use super::*;

/// The old bodies. `pub(crate)` of the original is `pub` here; nothing else differs.
mod old {
    use crate::ApiError;
    use crate::integrity_input;
    use std::net::IpAddr;
    use std::net::SocketAddr;

    pub fn cluster_role_rank(role: &str) -> u8 {
        match role {
            "Owner" => 1,
            "Admin" => 2,
            "Manager" => 3,
            "Viewer" => 4,
            _ => u8::MAX,
        }
    }
    pub fn is_valid_cluster_role(role: &str) -> bool {
        matches!(role, "Viewer" | "Manager" | "Admin")
    }
    pub fn is_valid_ingest_mode(mode: &str) -> bool {
        matches!(mode, "Active" | "Ignore")
    }
    pub fn is_valid_geo_level(level: &str) -> bool {
        matches!(level, "Continent" | "Country" | "Region" | "City")
    }
    pub const GEO_CONTINENT_CODES: [&str; 7] = ["AF", "AN", "AS", "EU", "NA", "OC", "SA"];
    pub const GEO_CITY_MAX_CHARS: usize = 128;
    pub fn is_valid_geo_code(level: &str, code: &str) -> bool {
        let upper_alnum = |c: char| c.is_ascii_uppercase() || c.is_ascii_digit();
        match level {
            "Continent" => GEO_CONTINENT_CODES.contains(&code),
            "Country" => code.len() == 2 && code.chars().all(|c| c.is_ascii_uppercase()),
            "Region" => (1..=3).contains(&code.len()) && code.chars().all(upper_alnum),
            "City" => {
                !code.is_empty()
                    && code.chars().count() <= GEO_CITY_MAX_CHARS
                    && !code.chars().any(char::is_control)
                    && code.trim() == code
            }
            _ => false,
        }
    }
    pub fn validate_geo_code(level: &str, code: &str) -> Result<(), ApiError> {
        if is_valid_geo_code(level, code) {
            return Ok(());
        }
        Err(ApiError::bad_request(0x00080094, "invalid geo block code"))
    }
    pub fn is_valid_ip_policy(policy: &str) -> bool {
        matches!(policy, "Allow" | "Deny")
    }
    pub fn is_valid_global_block_type(bt: &str) -> bool {
        matches!(bt, "Ingress" | "Total")
    }
    pub fn is_valid_license_level(level: &str) -> bool {
        crate::licence_resolver::parse_level_text(level).is_some_and(|t| t.admin_api)
    }

    pub const MAX_CONTAINER_ID_LEN: usize = 128;
    pub const MAX_SERVICE_NAME_LEN: usize = 256;
    pub const MAX_LOG_TAIL: u32 = 10_000;
    pub const DEFAULT_LOG_TAIL: u32 = 1000;

    pub fn is_valid_container_id(id: &str) -> bool {
        let bytes = id.as_bytes();
        !bytes.is_empty()
            && bytes.len() <= MAX_CONTAINER_ID_LEN
            && bytes[0].is_ascii_alphanumeric()
            && bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    }
    pub fn is_valid_service_name(name: &str) -> bool {
        let bytes = name.as_bytes();
        !bytes.is_empty()
            && bytes.len() <= MAX_SERVICE_NAME_LEN
            && (bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_')
            && bytes.iter().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'.' | b'@' | b'\\' | b'-')
            })
    }
    pub fn parse_log_tail(raw: Option<&str>) -> Option<u32> {
        let Some(raw) = raw else {
            return Some(DEFAULT_LOG_TAIL);
        };
        if raw.is_empty() || raw.len() > 10 || !raw.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        raw.parse::<u32>().ok().filter(|n| *n <= MAX_LOG_TAIL)
    }
    pub fn validate_container_id(id: &str) -> Result<(), ApiError> {
        if is_valid_container_id(id) {
            Ok(())
        } else {
            Err(ApiError::bad_request(
                0x00030027,
                "Invalid container id; use 1 to 128 letters, digits, '_', '.' or '-', starting with a letter or digit",
            ))
        }
    }
    pub fn validate_service_name(name: &str) -> Result<(), ApiError> {
        if is_valid_service_name(name) {
            Ok(())
        } else {
            Err(ApiError::bad_request(
                0x00030028,
                "Invalid service name; use 1 to 256 letters, digits, ':', '_', '.', '@', '\\' or '-', starting with a letter, digit or '_'",
            ))
        }
    }
    pub fn validate_log_tail(raw: Option<&str>) -> Result<u32, ApiError> {
        parse_log_tail(raw).ok_or_else(|| {
            ApiError::bad_request(
                0x00030029,
                "Invalid tail; use a whole number from 0 to 10000",
            )
        })
    }
    pub fn validate_watch_path(path: &str) -> Result<(), ApiError> {
        if path.is_empty() {
            return Err(ApiError::bad_request(0x000D0040, "path must not be empty"));
        }
        if path.len() > 4096 {
            return Err(ApiError::bad_request(0x000D0041, "path too long"));
        }
        if integrity_input::has_control_character(path) {
            return Err(ApiError::bad_request(
                0x000D0042,
                "path contains illegal byte",
            ));
        }
        if !(path.starts_with('/') || (path.len() >= 3 && path.as_bytes()[1] == b':')) {
            return Err(ApiError::bad_request(0x000D0043, "path must be absolute"));
        }
        if integrity_input::is_filesystem_root(path) {
            return Err(ApiError::bad_request(
                0x000D0048,
                "path must not be the filesystem root",
            ));
        }
        Ok(())
    }
    pub fn validate_snapshot_ts(ts: &str) -> Result<(), ApiError> {
        match integrity_input::snapshot_stamp(ts) {
            Ok(()) => Ok(()),
            Err(integrity_input::StampRefusal::WrongLength) => Err(ApiError::bad_request(
                0x000D0044,
                "invalid snapshot timestamp",
            )),
            Err(integrity_input::StampRefusal::NotCanonical) => Err(ApiError::bad_request(
                0x000D0045,
                "invalid snapshot timestamp",
            )),
        }
    }
    pub fn validate_report_id(s: &str) -> Result<(), ApiError> {
        if s.is_empty() || s.len() > 64 {
            return Err(ApiError::bad_request(0x000D0035, "invalid report_id"));
        }
        if !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(ApiError::bad_request(0x000D0036, "invalid report_id"));
        }
        Ok(())
    }

    // ---- the total gate (the decision half of `require_total_license_or_refuse` as it was) ----
    /// `lookup`: `Ok(level)` for a lookup that worked (`None` is "no active licence"), `Err(())` for one that failed.
    pub fn total_gate(
        lookup: Result<Option<String>, ()>,
        refusal: &'static str,
    ) -> Result<(), ApiError> {
        let level = match lookup {
            Ok(level) => level.unwrap_or_else(|| "Free".to_string()),
            Err(()) => {
                return Err(ApiError::service_unavailable(
                    0x000D0047,
                    "license level temporarily unavailable",
                ));
            }
        };
        if level == "Total" {
            Ok(())
        } else {
            Err(ApiError::forbidden(0x000D0032, refusal))
        }
    }

    // ---- IP stick and the address parser ----
    pub const MAX_ENTRY_LEN: usize = 64;
    pub fn parse_address(token: &str) -> Option<IpAddr> {
        if token.len() > MAX_ENTRY_LEN {
            return None;
        }
        let token = token.trim();
        if token.is_empty() {
            return None;
        }
        if let Ok(ip) = token.parse::<IpAddr>() {
            return Some(ip.to_canonical());
        }
        if let Ok(socket) = token.parse::<SocketAddr>() {
            return Some(socket.ip().to_canonical());
        }
        let inner = token.strip_prefix('[')?.strip_suffix(']')?;
        inner
            .parse::<std::net::Ipv6Addr>()
            .ok()
            .map(|ip| IpAddr::V6(ip).to_canonical())
    }
    pub fn pinned_text(ip: IpAddr) -> String {
        ip.to_canonical().to_string()
    }
    pub fn is_mismatch(ip_stick_mode: bool, pinned: &str, effective: Option<IpAddr>) -> bool {
        if ip_stick_mode {
            return false;
        }
        let Some(effective) = effective else {
            return false;
        };
        let Some(pinned) = parse_address(pinned) else {
            return false;
        };
        pinned != effective.to_canonical()
    }
    pub struct PinState {
        pub pinned_ip: String,
        pub ip_stick_mode: bool,
    }
    pub fn pin_wanted(
        ip_stick_mode: bool,
        stored_pin: &str,
        effective: IpAddr,
        ignore_reasons: &[i32],
    ) -> bool {
        if ignore_reasons.contains(&(crate::proto::v1::IgnoreReason::GeoBlocked as i32)) {
            return false;
        }
        if ip_stick_mode {
            stored_pin != pinned_text(effective)
        } else {
            stored_pin.is_empty()
        }
    }
    pub fn mismatch_after_pin(state: &PinState, effective: Option<IpAddr>) -> bool {
        is_mismatch(state.ip_stick_mode, &state.pinned_ip, effective)
    }

    // ---- the owner standing ----
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum OwnerState {
        Active,
        Deleted,
        Blocked,
        PlatformPaused,
        Missing,
    }
    impl OwnerState {
        pub fn classify(
            present: bool,
            deleted_at: Option<crate::datetime::Timestamp>,
            blocked_at: Option<crate::datetime::Timestamp>,
            platform_paused: bool,
        ) -> OwnerState {
            if !present {
                OwnerState::Missing
            } else if deleted_at.is_some() {
                OwnerState::Deleted
            } else if blocked_at.is_some() {
                OwnerState::Blocked
            } else if platform_paused {
                OwnerState::PlatformPaused
            } else {
                OwnerState::Active
            }
        }
        pub fn label(self) -> &'static str {
            match self {
                OwnerState::Active => "active",
                OwnerState::Deleted => "deleted",
                OwnerState::Blocked => "blocked",
                OwnerState::PlatformPaused => "platform-paused",
                OwnerState::Missing => "missing",
            }
        }
        pub fn may_run_agents(self) -> bool {
            self == OwnerState::Active
        }
        pub fn hides_cluster_from_members(self) -> bool {
            self == OwnerState::Deleted
        }
    }
    /// The SQL condition of the Manager view as it stood at f4326ff5 (copied; only the receiver differs).
    pub fn manager_condition(user_param: usize) -> String {
        format!(
            "(is_global = TRUE \
                 OR (incidents.cluster_id, \
                     CASE WHEN pg_input_is_valid(incidents.metadata_json, 'jsonb') \
                          THEN incidents.metadata_json::JSONB ->> 'rule_id' END) \
                    IN (SELECT ar.cluster_id, ar.id::TEXT FROM alert_rules ar \
                        WHERE ar.target_user_id = ${user_param}) \
                 OR (incidents.cluster_id, \
                     CASE WHEN pg_input_is_valid(incidents.metadata_json, 'jsonb') \
                          THEN incidents.metadata_json::JSONB ->> 'group_id' END) \
                    IN (SELECT ar.cluster_id, ar.group_id::TEXT FROM alert_rules ar \
                        WHERE ar.target_user_id = ${user_param} AND ar.group_id IS NOT NULL))"
        )
    }
    /// The old incident views as a tag: `all`, `global`, `manager:<id>`.
    pub fn visibility_tag(role: &str, user_id: uuid::Uuid) -> (&'static str, Option<uuid::Uuid>) {
        match role {
            "Viewer" => ("global", None),
            "Manager" => ("manager", Some(user_id)),
            _ => ("all", None),
        }
    }
}

// ----------------------------------------------------------------------------------------------- generator

/// xorshift64*: deterministic, no dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn pick<'a>(&mut self, pool: &'a [&'a str]) -> &'a str {
        pool[self.below(pool.len())]
    }
}

const ASCII_POOL: &[&str] = &[
    "a", "b", "z", "A", "B", "Z", "0", "1", "9", "_", ".", "-", ":", "@", "\\", "/", "?", "#", "%",
    "$", ";", "'", "\"", "`", " ", "\t", "\n", "\r", "\0", "\x7f", "\x1b", "\x01", ",", "*", "+",
    "=", "~", "!", "&", "<", ">", "(", ")", "[", "]", "{", "}", "|", "^",
];
const UNICODE_POOL: &[&str] = &[
    "\u{e9}",
    "\u{df}",
    "\u{130}",
    "\u{131}",
    "\u{212a}",
    "\u{ff21}",
    "\u{663}",
    "\u{ff11}",
    "\u{200b}",
    "\u{feff}",
    "\u{202e}",
    "\u{a0}",
    "\u{2028}",
    "\u{85}",
    "\u{3000}",
    "\u{65e5}\u{672c}",
    "\u{1f600}",
    "e\u{301}",
    "\u{ad}",
    "\u{430}",
    "\u{410}",
];

/// A random text of up to `max_pieces` pieces of the pools; `mix` is the share (of 8) that is Unicode.
fn gen_text(rng: &mut Rng, max_pieces: usize, mix: usize) -> String {
    let mut out = String::new();
    for _ in 0..rng.below(max_pieces + 1) {
        if rng.below(8) < mix {
            out.push_str(rng.pick(UNICODE_POOL));
        } else {
            out.push_str(rng.pick(ASCII_POOL));
        }
    }
    out
}

/// One random edit of a text that is (or was) valid: insert a piece, drop or replace a char, pad, change a case.
fn mutate(rng: &mut Rng, base: &str) -> String {
    let chars: Vec<char> = base.chars().collect();
    let mut chars = chars;
    match rng.below(7) {
        0 if !chars.is_empty() => {
            let at = rng.below(chars.len());
            chars.remove(at);
        }
        1 => {
            let at = rng.below(chars.len() + 1);
            let piece = if rng.below(2) == 0 {
                rng.pick(ASCII_POOL)
            } else {
                rng.pick(UNICODE_POOL)
            };
            for (i, c) in piece.chars().enumerate() {
                chars.insert(at + i, c);
            }
        }
        2 if !chars.is_empty() => {
            let at = rng.below(chars.len());
            chars[at] = rng.pick(ASCII_POOL).chars().next().unwrap_or('x');
        }
        3 => chars.insert(0, ' '),
        4 => chars.push('\n'),
        5 => {
            return base
                .chars()
                .map(|c| {
                    if c.is_ascii_lowercase() {
                        c.to_ascii_uppercase()
                    } else {
                        c.to_ascii_lowercase()
                    }
                })
                .collect();
        }
        _ => {}
    }
    chars.into_iter().collect()
}

/// The texts every validator is run on: boundary-length and structured ones plus `count` random and mutated ones.
fn corpus(seed: u64, count: usize, bases: &[&str], lengths: &[usize]) -> Vec<String> {
    let mut rng = Rng(seed);
    let mut out: Vec<String> = vec![
        String::new(),
        " ".into(),
        "\0".into(),
        "\n".into(),
        "-".into(),
        "_".into(),
        ".".into(),
    ];
    out.extend(bases.iter().map(|b| b.to_string()));
    for &n in lengths {
        for fill in ["a", "Z", "0", "-", "_", ".", "\u{e9}", "/", "\0", " "] {
            out.push(fill.repeat(n));
        }
        // a valid-looking text with a bad byte at the edge, and a bad first byte
        out.push(format!("a{}", "b".repeat(n.saturating_sub(1))));
        out.push(format!("a{}\n", "b".repeat(n.saturating_sub(1))));
        out.push(format!("{}\0", "b".repeat(n)));
        out.push(format!("-{}", "b".repeat(n.saturating_sub(1))));
        out.push(format!("/{}", "b".repeat(n.saturating_sub(1))));
    }
    for i in 0..count {
        let t = gen_text(&mut rng, 24, if i % 3 == 0 { 3 } else { 0 });
        out.push(t);
        if !bases.is_empty() {
            let base = bases[rng.below(bases.len())];
            out.push(mutate(&mut rng, base));
            let twice = mutate(&mut rng, base);
            out.push(mutate(&mut rng, &twice));
        }
    }
    out
}

/// What the HTTP layer sends for a refusal: status, JSON code, message text, `Retry-After`.
type Answer = Option<(u16, u64, String, Option<u64>)>;

fn answer<T>(result: Result<T, ApiError>) -> Answer {
    result.err().map(|e| {
        (
            e.status.as_u16(),
            e.code,
            e.message.clone(),
            e.retry_after_secs(),
        )
    })
}

/// The refusals (code and message) a run observed: every variant of the mapping must be reached.
#[derive(Default)]
struct Seen(std::collections::BTreeSet<(u64, String)>);

impl Seen {
    fn note(&mut self, a: &Answer) {
        if let Some((_, code, message, _)) = a {
            self.0.insert((*code, message.clone()));
        }
    }
}

/// Every variant of `ValidationError` answers one of these codes; the run must have produced each at least once.
const ALL_CODES: [u64; 13] = [
    0x0008_0094,
    0x0003_0027,
    0x0003_0028,
    0x0003_0029,
    0x000D_0040,
    0x000D_0041,
    0x000D_0042,
    0x000D_0043,
    0x000D_0048,
    0x000D_0044,
    0x000D_0045,
    0x000D_0035,
    0x000D_0036,
];

// ----------------------------------------------------------------------------------------------- validators

#[test]
fn qa_d4_the_validators_answer_like_the_old_ones_over_generated_inputs() {
    let mut seen = Seen::default();
    let mut compared = 0usize;

    // container id (limit 128 bytes)
    let uuid_like = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    for t in corpus(
        1,
        6000,
        &[
            "web",
            "a",
            "A1",
            "my_app-1.2",
            uuid_like,
            "web/json?x=",
            "-x",
            "_x",
            "a b",
        ],
        &[1, 127, 128, 129, 255, 256, 257, 4096],
    ) {
        let (o, n) = (old::validate_container_id(&t), validate_container_id(&t));
        assert_eq!(
            old::is_valid_container_id(&t),
            is_valid_container_id(&t),
            "container id bool {t:?}"
        );
        let (o, n) = (answer(o), answer(n));
        assert_eq!(o, n, "container id {t:?}");
        seen.note(&n);
        compared += 1;
    }
    // service name (limit 256 bytes)
    for t in corpus(
        2,
        6000,
        &[
            "sshd.service",
            "getty@tty1.service",
            "systemd-fsck@dev-disk-by\\x2duuid-1234.service",
            "_x",
            "-x",
            "com.apple.metadata.mds",
            "a/b",
            "a b",
            "a;b",
        ],
        &[1, 255, 256, 257, 4096],
    ) {
        assert_eq!(
            old::is_valid_service_name(&t),
            is_valid_service_name(&t),
            "service bool {t:?}"
        );
        let (o, n) = (
            answer(old::validate_service_name(&t)),
            answer(validate_service_name(&t)),
        );
        assert_eq!(o, n, "service name {t:?}");
        seen.note(&n);
        compared += 1;
    }
    // tail: None, empty, digits, signs, spaces, leading zeros, the edge of 10000 and of u32, Unicode digits
    let mut tails: Vec<Option<String>> = vec![None, Some(String::new())];
    for t in corpus(
        3,
        4000,
        &[
            "0",
            "1",
            "1000",
            "9999",
            "10000",
            "10001",
            "00010000",
            "0000000000",
            "00000000001",
            "4294967295",
            "4294967296",
            "99999999999",
            "+5",
            "-0",
            "-1",
            "1e3",
            "0x10",
            "1.0",
            "1 ",
            " 1",
            "\u{663}\u{661}",
            "\u{ff11}\u{ff10}",
            "1_000",
            "١٢٣",
        ],
        &[10, 11, 20],
    ) {
        tails.push(Some(t));
    }
    for raw in 0..=10_005u32 {
        tails.push(Some(raw.to_string()));
        tails.push(Some(format!("{raw:011}")));
    }
    for t in &tails {
        let r = t.as_deref();
        assert_eq!(
            old::parse_log_tail(r),
            parse_log_tail(r),
            "parse_log_tail {t:?}"
        );
        let (o, n) = (old::validate_log_tail(r), validate_log_tail(r));
        let (ov, nv) = (o.as_ref().ok().copied(), n.as_ref().ok().copied());
        assert_eq!(ov, nv, "validate_log_tail value {t:?}");
        let (o, n) = (answer(o), answer(n));
        assert_eq!(o, n, "log tail {t:?}");
        seen.note(&n);
        compared += 1;
    }
    // watch path (limit 4096 bytes)
    let mut paths = corpus(
        4,
        8000,
        &[
            "/",
            "//",
            "/.",
            "/..",
            "/etc",
            "/etc/",
            "/var/www",
            "C:",
            "C:\\",
            "C:/",
            "c:\\",
            "C:\\Windows",
            "a:b",
            "x:/",
            "\\\\?\\C:\\",
            "\\\\server\\share",
            "relative/path",
            "./x",
            "~",
            "/a\nb",
            "/a\0b",
            "/a\tb",
            "/a\u{7f}b",
            "/a\u{85}b",
            "/a\u{2028}b",
            "/\u{e9}",
            "/\u{1f600}",
        ],
        &[1, 2, 3, 4095, 4096, 4097, 8192],
    );
    for len in [4094usize, 4095, 4096, 4097] {
        paths.push(format!("/{}", "a".repeat(len - 1)));
        paths.push(format!("C:{}", "a".repeat(len - 2)));
        paths.push(format!("/{}\u{e9}", "a".repeat(len - 3)));
        paths.push(format!("{}/", "/".repeat(len)));
    }
    for t in &paths {
        let (o, n) = (
            answer(old::validate_watch_path(t)),
            answer(validate_watch_path(t)),
        );
        assert_eq!(o, n, "watch path {:?}", &t[..t.len().min(80)]);
        seen.note(&n);
        compared += 1;
    }
    // snapshot stamp
    let mut stamps = corpus(
        5,
        6000,
        &[
            "baseline",
            "Baseline",
            "baseline ",
            "20260422T040000Z",
            "20260229T040000Z",
            "20240229T040000Z",
            "20260431T040000Z",
            "20261301T040000Z",
            "20260100T040000Z",
            "20260422T240000Z",
            "20260422T046000Z",
            "20260422T040060Z",
            "20260422t040000z",
            "20260422T040000z",
            "2026-04-22T04:00Z",
            "20260422 040000Z",
            "\u{ff12}0260422T040000Z",
            "0000",
        ],
        &[8, 15, 16, 17],
    );
    for d in [
        "20260422T040000Z",
        "20260422T235959Z",
        "20000101T000000Z",
        "99991231T235959Z",
        "00000101T000000Z",
        "21000229T000000Z",
        "20000229T000000Z",
    ] {
        stamps.push(d.to_string());
        stamps.push(format!("{d}\n"));
        stamps.push(format!(" {d}"));
    }
    // 16 BYTES that are not 16 characters (multi-byte), and 16 characters that are more than 16 bytes
    stamps.push("2026042\u{e9}T04000Z".to_string());
    stamps.push("\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}".to_string());
    for t in &stamps {
        let (o, n) = (
            answer(old::validate_snapshot_ts(t)),
            answer(validate_snapshot_ts(t)),
        );
        assert_eq!(o, n, "snapshot stamp {t:?}");
        seen.note(&n);
        compared += 1;
    }
    // report id (limit 64 bytes)
    for t in corpus(
        6,
        6000,
        &[
            "550e8400-e29b-41d4-a716-446655440000",
            "a",
            "-",
            "--",
            "a_b",
            "a.b",
            "../x",
            "a/b",
            "a b",
            "a\nb",
            "a\0b",
            "\u{e9}",
            "\u{ff11}",
        ],
        &[1, 63, 64, 65, 128],
    ) {
        let (o, n) = (
            answer(old::validate_report_id(&t)),
            answer(validate_report_id(&t)),
        );
        assert_eq!(o, n, "report id {t:?}");
        seen.note(&n);
        compared += 1;
    }
    // geo code: every level (and a few non-levels) with generated codes
    let levels = [
        "Continent",
        "Country",
        "Region",
        "City",
        "continent",
        "COUNTRY",
        "Country ",
        "",
        "Cities",
        "Global",
        "region\0",
    ];
    let mut codes = corpus(
        7,
        5000,
        &[
            "EU",
            "AF",
            "AN",
            "AS",
            "NA",
            "OC",
            "SA",
            "DE",
            "de",
            "D",
            "DEU",
            "CA",
            "CA-ON",
            "ON",
            "BC",
            "1",
            "12",
            "123",
            "1234",
            "A1",
            "a1",
            "Z9Z",
            "Berlin",
            " Berlin",
            "Berlin ",
            "San Jos\u{e9}",
            "New\u{a0}York",
            "Zürich",
            "S\u{e3}o Paulo",
            "\u{3000}Tokyo",
            "Tokyo\u{3000}",
            "Paris\n",
            "Pa\0ris",
            "\u{85}x",
            "x\u{85}",
        ],
        &[1, 2, 3, 4, 127, 128, 129, 130, 300],
    );
    for n in [127usize, 128, 129] {
        codes.push("\u{e9}".repeat(n)); // characters, not bytes
        codes.push("\u{1f600}".repeat(n));
        codes.push(format!("{}x", " ".repeat(n - 1)));
    }
    for level in levels {
        assert_eq!(
            old::is_valid_geo_level(level),
            is_valid_geo_level(level),
            "geo level {level:?}"
        );
        for code in &codes {
            assert_eq!(
                old::is_valid_geo_code(level, code),
                is_valid_geo_code(level, code),
                "geo code {level:?} {code:?}"
            );
            let (o, n) = (
                answer(old::validate_geo_code(level, code)),
                answer(validate_geo_code(level, code)),
            );
            assert_eq!(o, n, "validate_geo_code {level:?} {code:?}");
            seen.note(&n);
            compared += 1;
        }
    }
    // the closed spellings and the role names, over the same generated texts
    let mut spell = corpus(
        8,
        5000,
        &[
            "Active",
            "Ignore",
            "Allow",
            "Deny",
            "Ingress",
            "Total",
            "Viewer",
            "Manager",
            "Admin",
            "Owner",
            "Level360",
            "Level720",
            "360",
            "720",
            "Free",
            "Continent",
            "City",
        ],
        &[1, 8, 64],
    );
    for s in [
        "active",
        "ACTIVE",
        "ignore",
        "allow",
        "deny",
        "ingress",
        "total",
        "TOTAL",
        "Total ",
        " Total",
        "Level 360",
        "Level360\0",
        "L360",
        "Free",
        "free",
        "None",
        "Superuser",
        "OWNER",
        "Owner\0",
        "\u{430}dmin",
    ] {
        spell.push(s.to_string());
    }
    for s in &spell {
        assert_eq!(
            old::cluster_role_rank(s),
            cluster_role_rank(s),
            "rank {s:?}"
        );
        assert_eq!(
            old::is_valid_cluster_role(s),
            is_valid_cluster_role(s),
            "assignable role {s:?}"
        );
        assert_eq!(
            old::is_valid_ingest_mode(s),
            is_valid_ingest_mode(s),
            "ingest mode {s:?}"
        );
        assert_eq!(
            old::is_valid_ip_policy(s),
            is_valid_ip_policy(s),
            "ip policy {s:?}"
        );
        assert_eq!(
            old::is_valid_global_block_type(s),
            is_valid_global_block_type(s),
            "block type {s:?}"
        );
        assert_eq!(
            old::is_valid_license_level(s),
            is_valid_license_level(s),
            "licence level {s:?}"
        );
        // the visibility view of the role, and the value the condition binds
        let user = uuid::Uuid::from_u128(0xabc);
        let view = incident_visibility::IncidentVisibility::for_role(s, user);
        let (tag, bound) = old::visibility_tag(s, user);
        let got = match view {
            incident_visibility::IncidentVisibility::All => "all",
            incident_visibility::IncidentVisibility::GlobalOnly => "global",
            incident_visibility::IncidentVisibility::ManagerScope(id) => {
                assert_eq!(id, user, "the manager scope carries the caller: {s:?}");
                "manager"
            }
        };
        assert_eq!(tag, got, "incident view of {s:?}");
        assert_eq!(bound, view.bound_user(), "bound user of {s:?}");
        compared += 1;
    }
    assert_eq!(old::MAX_CONTAINER_ID_LEN, MAX_CONTAINER_ID_LEN);
    assert_eq!(old::MAX_SERVICE_NAME_LEN, MAX_SERVICE_NAME_LEN);
    assert_eq!(old::MAX_LOG_TAIL, MAX_LOG_TAIL);
    assert_eq!(old::DEFAULT_LOG_TAIL, DEFAULT_LOG_TAIL);
    assert_eq!(old::GEO_CONTINENT_CODES, GEO_CONTINENT_CODES);
    assert_eq!(old::GEO_CITY_MAX_CHARS, GEO_CITY_MAX_CHARS);

    // every variant of the mapping was reached by some generated input, with the same code AND text as the old function
    let codes_seen: std::collections::BTreeSet<u64> = seen.0.iter().map(|(c, _)| *c).collect();
    for code in ALL_CODES {
        assert!(
            codes_seen.contains(&code),
            "no generated input reached the refusal {code:#x}: the mapping variant is untested"
        );
    }
    // and nothing else: no other code is ever answered by these validators
    assert_eq!(codes_seen.len(), ALL_CODES.len(), "{codes_seen:x?}");
    assert!(compared > 60_000, "compared {compared}");
    eprintln!(
        "qa_d4: {compared} validator comparisons, {} distinct refusals observed",
        seen.0.len()
    );
}

/// The mapping table itself, from the OLD functions: one input per variant, the exact `(status, code, text)`; and the two
/// snapshot variants that share a text are told apart by their codes (a single `From` impl could silently unify them).
#[test]
fn qa_d4_each_variant_of_the_mapping_is_the_answer_of_exactly_one_old_refusal() {
    let long_path = "/".to_string() + &"a".repeat(4096);
    let cases: Vec<(&str, Answer, Answer)> = vec![
        (
            "geo",
            answer(old::validate_geo_code("Country", "de")),
            answer(validate_geo_code("Country", "de")),
        ),
        (
            "container",
            answer(old::validate_container_id("")),
            answer(validate_container_id("")),
        ),
        (
            "service",
            answer(old::validate_service_name("-x")),
            answer(validate_service_name("-x")),
        ),
        (
            "tail",
            answer(old::validate_log_tail(Some("10001"))),
            answer(validate_log_tail(Some("10001"))),
        ),
        (
            "path empty",
            answer(old::validate_watch_path("")),
            answer(validate_watch_path("")),
        ),
        (
            "path long",
            answer(old::validate_watch_path(&long_path)),
            answer(validate_watch_path(&long_path)),
        ),
        (
            "path byte",
            answer(old::validate_watch_path("/a\0")),
            answer(validate_watch_path("/a\0")),
        ),
        (
            "path relative",
            answer(old::validate_watch_path("a/b")),
            answer(validate_watch_path("a/b")),
        ),
        (
            "path root",
            answer(old::validate_watch_path("/")),
            answer(validate_watch_path("/")),
        ),
        (
            "stamp length",
            answer(old::validate_snapshot_ts("x")),
            answer(validate_snapshot_ts("x")),
        ),
        (
            "stamp canon",
            answer(old::validate_snapshot_ts("20261301T040000Z")),
            answer(validate_snapshot_ts("20261301T040000Z")),
        ),
        (
            "report length",
            answer(old::validate_report_id("")),
            answer(validate_report_id("")),
        ),
        (
            "report charset",
            answer(old::validate_report_id("a/b")),
            answer(validate_report_id("a/b")),
        ),
    ];
    let mut codes = std::collections::BTreeSet::new();
    for (name, old_answer, new_answer) in cases {
        assert!(
            old_answer.is_some(),
            "{name}: the input is refused by the old function"
        );
        assert_eq!(old_answer, new_answer, "{name}");
        let (status, code, _, retry) = new_answer.unwrap();
        assert_eq!(status, 400, "{name}: every simple-input refusal is a 400");
        assert_eq!(retry, None, "{name}: no Retry-After");
        assert!(
            codes.insert(code),
            "{name}: the code {code:#x} is shared by two variants"
        );
    }
    assert_eq!(codes.len(), 13);
}

// ----------------------------------------------------------------------------------------------- the total gate

#[test]
fn qa_d4_the_total_gate_decides_like_the_old_gate_over_every_fact() {
    use vezha_domain::licensing::{LicenceLookup, TotalGateRefusal, decide_total_gate};
    let mut levels: Vec<Option<String>> = vec![None];
    for l in [
        "Total",
        "total",
        "TOTAL",
        "Total ",
        " Total",
        "Total\0",
        "Free",
        "free",
        "360",
        "720",
        "Level360",
        "Level720",
        "",
        "Totals",
        "Tota",
        "\u{ff34}otal",
    ] {
        levels.push(Some(l.to_string()));
    }
    let refusal = "the caller's own refusal text";
    // the mapping the backend applies to the domain's refusal, as `require_total_license_or_refuse` writes it
    let map = |r: Result<(), TotalGateRefusal>| -> Result<(), ApiError> {
        match r {
            Ok(()) => Ok(()),
            Err(TotalGateRefusal::LevelUnavailable) => Err(ApiError::service_unavailable(
                ERR_LICENSE_LEVEL_UNAVAILABLE,
                "license level temporarily unavailable",
            )),
            Err(TotalGateRefusal::TotalRequired) => Err(ApiError::forbidden(0x000D0032, refusal)),
        }
    };
    for l in &levels {
        let (o, n) = (
            answer(old::total_gate(Ok(l.clone()), refusal)),
            answer(map(decide_total_gate(LicenceLookup::Level(l.clone())))),
        );
        assert_eq!(o, n, "level {l:?}");
        // the 403 is the only answer for a level that was read; it is never the 503
        assert!(o.as_ref().is_none_or(|a| a.0 == 403 && a.1 == 0x000D_0032));
        assert_eq!(
            l.as_deref() == Some("Total"),
            o.is_none(),
            "only exactly `Total` passes: {l:?}"
        );
    }
    let (o, n) = (
        answer(old::total_gate(Err(()), refusal)),
        answer(map(decide_total_gate(LicenceLookup::Unavailable))),
    );
    assert_eq!(o, n);
    let a = o.expect("a failed lookup refuses");
    assert_eq!(
        (a.0, a.1),
        (503, 0x000D_0047),
        "a failed lookup is the 503 of the outage contract, never the 403 (VEZHA-214)"
    );
    assert_eq!(a.3, Some(5), "and it carries the transient Retry-After");
    assert_eq!(ERR_LICENSE_LEVEL_UNAVAILABLE, 0x000D_0047);
}

// ----------------------------------------------------------------------------------------------- roles and standing

#[test]
fn qa_d4_owner_state_and_standing_over_every_combination() {
    let some = Some(datetime::from_unix(1_700_000_000, 0).expect("a timestamp"));
    let mut combos = 0;
    for present in [false, true] {
        for deleted in [None, some] {
            for blocked in [None, some] {
                for paused in [false, true] {
                    let (o, n) = (
                        old::OwnerState::classify(present, deleted, blocked, paused),
                        owner_standing::OwnerState::classify(present, deleted, blocked, paused),
                    );
                    let tag = |s: owner_standing::OwnerState| match s {
                        owner_standing::OwnerState::Active => old::OwnerState::Active,
                        owner_standing::OwnerState::Deleted => old::OwnerState::Deleted,
                        owner_standing::OwnerState::Blocked => old::OwnerState::Blocked,
                        owner_standing::OwnerState::PlatformPaused => {
                            old::OwnerState::PlatformPaused
                        }
                        owner_standing::OwnerState::Missing => old::OwnerState::Missing,
                    };
                    assert_eq!(
                        o,
                        tag(n),
                        "classify({present}, {deleted:?}, {blocked:?}, {paused})"
                    );
                    assert_eq!(o.label(), n.label());
                    assert_eq!(o.may_run_agents(), n.may_run_agents());
                    assert_eq!(
                        o.hides_cluster_from_members(),
                        n.hides_cluster_from_members()
                    );
                    for is_admin in [false, true] {
                        let st = owner_standing::OwnerStanding { state: n, is_admin };
                        assert_eq!(st.exists(), o != old::OwnerState::Missing);
                        assert_eq!(
                            st.is_live(),
                            !matches!(o, old::OwnerState::Missing | old::OwnerState::Deleted)
                        );
                    }
                    combos += 1;
                }
            }
        }
    }
    assert_eq!(combos, 16);
    // `account_row_for`: the mapping of every state x admin x paused-rule to the HTTP answer is unchanged text
    for state in [
        owner_standing::OwnerState::Active,
        owner_standing::OwnerState::Deleted,
        owner_standing::OwnerState::Blocked,
        owner_standing::OwnerState::PlatformPaused,
        owner_standing::OwnerState::Missing,
    ] {
        for is_admin in [false, true] {
            for rule in [PausedRule::Refuse, PausedRule::Allow] {
                let got = account_row_for(state, is_admin, rule);
                let want: Option<(u16, u64)> = match (state, is_admin, rule) {
                    (owner_standing::OwnerState::Deleted, _, _) => Some((403, 0x0001_0016)),
                    (owner_standing::OwnerState::Blocked, _, _) => Some((403, 0x0001_0017)),
                    (owner_standing::OwnerState::PlatformPaused, false, PausedRule::Refuse) => {
                        Some((403, codes::ERR_ACCOUNT_PAUSED))
                    }
                    _ => None,
                };
                assert_eq!(
                    got.as_ref().err().map(|e| (e.status.as_u16(), e.code)),
                    want,
                    "{state:?} admin={is_admin} {rule:?}"
                );
            }
        }
    }
}

/// The SQL text of each incident view, pinned to the text of `f4326ff5` (the three arms and the placeholder number). The
/// text was diffed against the old file by hand; this keeps a later edit from changing it silently.
#[test]
fn qa_d4_the_incident_visibility_condition_is_the_sql_of_the_old_file() {
    use crate::incident_visibility::IncidentVisibilitySql as _;
    use incident_visibility::IncidentVisibility as V;
    let user = uuid::Uuid::from_u128(7);
    for n in [0usize, 1, 2, 3, 9, 10, 99, 1000] {
        assert_eq!(V::All.condition(n), "TRUE");
        assert_eq!(V::GlobalOnly.condition(n), "is_global = TRUE");
        assert_eq!(
            V::ManagerScope(user).condition(n),
            old::manager_condition(n),
            "the Manager view at ${n}"
        );
    }
}

// ----------------------------------------------------------------------------------------------- IP stick

fn addr_corpus() -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let fixed = [
        "192.0.2.1",
        "192.0.2.1:443",
        "192.0.2.1:0",
        "192.0.2.1:65535",
        "192.0.2.1:65536",
        "192.0.2.1:-1",
        "192.0.2.1:",
        "192.0.2.1:abc",
        "2001:db8::1",
        "[2001:db8::1]",
        "[2001:db8::1]:443",
        "[2001:db8::1]:",
        "[2001:db8::1",
        "2001:db8::1]",
        "[[2001:db8::1]]",
        "[::1]",
        "::1",
        "::",
        "[::]",
        "::ffff:192.0.2.1",
        "[::ffff:192.0.2.1]",
        "[::ffff:192.0.2.1]:80",
        "::ffff:c000:201",
        "::FFFF:192.0.2.1",
        "0:0:0:0:0:ffff:192.0.2.1",
        "::192.0.2.1",
        "64:ff9b::192.0.2.1",
        "64:ff9b::c000:201",
        "64:ff9b:1::1",
        "2002:c000:0201::",
        "fe80::1%eth0",
        "fe80::1%0",
        "[fe80::1%eth0]",
        "fe80::1%",
        "fe80::1",
        "192.168.001.001",
        "192.168.1.01",
        "01.1.1.1",
        "0.0.0.0",
        "255.255.255.255",
        "256.1.1.1",
        "1.1.1",
        "1.1.1.1.1",
        "1.1.1.",
        ".1.1.1",
        "1..1.1",
        "0x7f.0.0.1",
        "127.1",
        "2130706433",
        "0177.0.0.1",
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "169.254.1.1",
        "100.64.0.1",
        "::ffff:127.0.0.1",
        "[::ffff:10.0.0.1]:80",
        " 192.0.2.1",
        "192.0.2.1 ",
        "\t192.0.2.1\n",
        "\u{a0}192.0.2.1",
        "192.0.2.1\u{a0}",
        "\u{3000}2001:db8::1\u{3000}",
        "192.0.2.1\0",
        "\u{0}192.0.2.1",
        "192.0.2.1,198.51.100.1",
        "192.0.2.1, 198.51.100.1",
        "unknown",
        "_hidden",
        "localhost",
        "example.com",
        "example.com:80",
        "",
        " ",
        "[]",
        "[",
        "]",
        "::g",
        "1:2:3:4:5:6:7:8",
        "1:2:3:4:5:6:7:8:9",
        "1:2:3:4:5:6:7::",
        "::1:2:3:4:5:6:7",
        "1::2::3",
        "\u{ff11}.\u{ff12}.\u{ff13}.\u{ff14}",
        "1.2.3.\u{663}",
        "1.2.3.4\u{200b}",
        "٣.٣.٣.٣",
    ];
    out.extend(fixed.iter().map(|s| s.to_string()));
    // the 64-byte cap: tokens of 63, 64, 65 bytes that are otherwise valid (zero-padded, whitespace-padded)
    for pad in [0usize, 1, 10, 20, 40, 50, 55, 56, 57, 58, 59, 60] {
        out.push(format!("{}192.0.2.1", " ".repeat(pad)));
        out.push(format!("192.0.2.1{}", " ".repeat(pad)));
        out.push(format!("[{}2001:db8::1]", "0:".repeat(pad / 2)));
        out.push(format!("{}2001:db8::1", "0".repeat(pad)));
        out.push(format!("::ffff:{}1.2.3.4", "0".repeat(pad)));
    }
    for n in [60usize, 61, 62, 63, 64, 65, 66] {
        out.push("1".repeat(n));
        out.push(format!("{}{}", "a:".repeat(n / 2), "1"));
        out.push(format!("[{}]", "0".repeat(n.saturating_sub(2))));
    }
    // random address-looking text
    let mut rng = Rng(0x1234_5678_9abc_def1);
    let pool = [
        "0", "1", "9", "a", "f", "F", ":", ".", "[", "]", "%", " ", "::", "ffff", "255", "256",
        "00", "/", "-",
    ];
    for _ in 0..20_000 {
        let mut s = String::new();
        for _ in 0..rng.below(14) {
            s.push_str(rng.pick(&pool));
        }
        out.push(s);
    }
    // random valid addresses of every shape
    for _ in 0..4000 {
        let v4 = format!(
            "{}.{}.{}.{}",
            rng.below(256),
            rng.below(256),
            rng.below(256),
            rng.below(256)
        );
        let words: Vec<String> = (0..8)
            .map(|_| format!("{:x}", rng.next() & 0xffff))
            .collect();
        let v6 = words.join(":");
        out.push(v4.clone());
        out.push(format!("{v4}:{}", rng.below(70_000)));
        out.push(v6.clone());
        out.push(format!("[{v6}]"));
        out.push(format!("[{v6}]:{}", rng.below(70_000)));
        out.push(format!("::ffff:{v4}"));
        out.push(format!("[::ffff:{v4}]:{}", rng.below(70_000)));
        out.push(format!("64:ff9b::{v4}"));
        out.push(format!("  {v4}\t"));
    }
    out
}

#[test]
fn qa_d4_parse_address_over_core_net_reads_every_token_like_over_std_net() {
    let mut parsed = 0usize;
    for t in addr_corpus() {
        let (o, n) = (old::parse_address(&t), client_ip::parse_address(&t));
        assert_eq!(o, n, "parse_address({t:?})");
        assert_eq!(n, vezha_domain::client_address::parse_address(&t));
        if let Some(ip) = n {
            parsed += 1;
            // the one canonical form: never an IPv4-mapped IPv6 address
            assert_eq!(ip, ip.to_canonical(), "{t:?}");
            if let std::net::IpAddr::V6(v6) = ip {
                assert!(
                    v6.to_ipv4_mapped().is_none(),
                    "{t:?} must read as the IPv4 address"
                );
            }
            assert_eq!(old::pinned_text(ip), ip_stick::pinned_text(ip));
        }
    }
    assert!(
        parsed > 20_000,
        "the corpus must hold many addresses: {parsed}"
    );
    eprintln!(
        "qa_d4: {} tokens, {parsed} read as an address",
        addr_corpus().len()
    );
    // the cap and the known shapes, written out
    let one = |t: &str| client_ip::parse_address(t).map(|ip| ip.to_string());
    assert_eq!(one("::ffff:192.0.2.1").as_deref(), Some("192.0.2.1"));
    assert_eq!(one("[::ffff:192.0.2.1]:80").as_deref(), Some("192.0.2.1"));
    assert_eq!(
        one("64:ff9b::192.0.2.1").as_deref(),
        Some("64:ff9b::c000:201"),
        "NAT64 is not unwrapped"
    );
    assert_eq!(one("fe80::1%eth0"), None, "a zone id is not an address");
    assert_eq!(
        one("192.168.001.001"),
        None,
        "leading zeros are not an address"
    );
    assert_eq!(
        one("[192.0.2.1]"),
        None,
        "an IPv4 address in brackets is not one"
    );
    assert_eq!(one(" 192.0.2.1\t").as_deref(), Some("192.0.2.1"));
    assert_eq!(
        one(&format!("{}192.0.2.1", " ".repeat(64 - 9))).as_deref(),
        Some("192.0.2.1"),
        "exactly 64 bytes is read"
    );
    assert_eq!(
        one(&format!("{}192.0.2.1", " ".repeat(64 - 8))),
        None,
        "65 bytes is not looked at"
    );
}

#[test]
fn qa_d4_the_ip_stick_rules_decide_like_the_old_ones_over_a_grid() {
    let effectives: Vec<Option<std::net::IpAddr>> = [
        None,
        Some("203.0.113.50"),
        Some("198.51.100.9"),
        Some("::ffff:203.0.113.50"),
        Some("::ffff:198.51.100.9"),
        Some("2001:db8::1"),
        Some("2001:DB8:0:0:0:0:0:1"),
        Some("64:ff9b::203.0.113.50"),
        Some("::1"),
        Some("127.0.0.1"),
        Some("0.0.0.0"),
        Some("::"),
        Some("::ffff:0.0.0.0"),
    ]
    .iter()
    .map(|t| t.map(|s| s.parse().expect("an address")))
    .collect();
    let pins = [
        "",
        "203.0.113.50",
        "198.51.100.9",
        "::ffff:203.0.113.50",
        "2001:db8::1",
        "2001:0db8:0:0:0:0:0:1",
        "[2001:db8::1]",
        "203.0.113.50:443",
        " 203.0.113.50 ",
        "not-an-address",
        "203.0.113.50, 198.51.100.9",
        "fe80::1%eth0",
        "64:ff9b::cb00:7132",
        "0.0.0.0",
        "127.0.0.1",
        "::",
        "::1",
        "203.000.113.050",
    ];
    let mut n = 0;
    for mode in [false, true] {
        for pin in pins {
            for eff in &effectives {
                assert_eq!(
                    old::is_mismatch(mode, pin, *eff),
                    ip_stick::is_mismatch(mode, pin, *eff),
                    "is_mismatch({mode}, {pin:?}, {eff:?})"
                );
                let state = ip_stick::PinState {
                    pinned_ip: pin.to_string(),
                    ip_stick_mode: mode,
                };
                let old_state = old::PinState {
                    pinned_ip: pin.to_string(),
                    ip_stick_mode: mode,
                };
                assert_eq!(
                    old::mismatch_after_pin(&old_state, *eff),
                    ip_stick::mismatch_after_pin(&state, *eff)
                );
                if let Some(ip) = eff {
                    assert_eq!(old::pinned_text(*ip), ip_stick::pinned_text(*ip));
                    // `pin_wanted` over EVERY subset of the ignore reasons the proto knows (and unknown numbers)
                    let reasons = [0i32, 1, 2, 3, 4, 5, -1, 99];
                    for mask in 0u32..(1 << reasons.len()) {
                        let set: Vec<i32> = reasons
                            .iter()
                            .enumerate()
                            .filter(|(i, _)| mask & (1 << i) != 0)
                            .map(|(_, r)| *r)
                            .collect();
                        assert_eq!(
                            old::pin_wanted(mode, pin, *ip, &set),
                            ip_stick::pin_wanted(mode, pin, *ip, &set),
                            "pin_wanted({mode}, {pin:?}, {ip}, {set:?})"
                        );
                        n += 1;
                    }
                }
            }
        }
    }
    // the wrapper reads exactly one reason: GEO BLOCKED (3); each of the others pins
    let ip: std::net::IpAddr = "203.0.113.50".parse().unwrap();
    for reason in [
        crate::proto::v1::IgnoreReason::Unspecified,
        crate::proto::v1::IgnoreReason::LicenseExpired,
        crate::proto::v1::IgnoreReason::PlatformPaused,
        crate::proto::v1::IgnoreReason::GeoBlocked,
        crate::proto::v1::IgnoreReason::IpMismatch,
    ] {
        let blocked = reason == crate::proto::v1::IgnoreReason::GeoBlocked;
        assert_eq!(
            ip_stick::pin_wanted(false, "", ip, &[reason as i32]),
            !blocked,
            "{reason:?}"
        );
        assert_eq!(
            ip_stick::pin_wanted(true, "198.51.100.9", ip, &[reason as i32]),
            !blocked,
            "{reason:?}"
        );
        assert!(
            !ip_stick::pin_wanted(true, "203.0.113.50", ip, &[reason as i32]),
            "{reason:?}: the pin already stands"
        );
    }
    assert!(n > 20_000, "grid size {n}");
}

// ----------------------------------------------------------------------------------------------- the total gate, over the database

/// `require_total_license_or_refuse` end to end (the load half and the mapping of the split): the status, the code AND the text of
/// every answer, for every licence level a server can have. The existing database tests of the gate compare status and code only
/// (`auth_db_outage_tests`), so a changed text (the caller's refusal, the 503 text) would pass them.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_qa_d4_the_total_gate_answers_every_level_with_the_old_status_code_and_text() {
    use super::cluster_fixture;
    use super::http_harness::TestApp;
    use super::pg_test_harness::TestDb;
    let db = TestDb::create().await.expect("create the test database");
    let fixture = cluster_fixture::seed(&db).await;
    let url = db.url().to_string();
    let app = TestApp::builder().database(db).build().await;
    let state = &app.state;
    let direct = connect_postgres(&url, "qa-d4-total-gate")
        .await
        .expect("connect");
    let (with_total, without) = (fixture.id("server_id"), fixture.id("db_server_id"));
    let refusal = "QA: the caller's own refusal text";
    let shape = |e: ApiError| {
        (
            e.status.as_u16(),
            e.code,
            e.message.clone(),
            e.retry_after_secs(),
        )
    };

    // the server of the fixture holds the Total licence: through
    assert!(
        require_total_license_or_refuse(state, with_total, refusal)
            .await
            .is_ok()
    );
    // a server with no licence is Free: the 403 with the caller's text, no Retry-After
    let err = require_total_license_or_refuse(state, without, refusal)
        .await
        .expect_err("Free");
    assert_eq!(shape(err), (403, 0x000D_0032, refusal.to_string(), None));
    // every other level of the licence the server holds is below Total: the same 403; the Total licence passes again
    for (level, passes) in [
        ("Level360", false),
        ("Level720", false),
        ("Total", true),
        ("Level360", false),
    ] {
        direct
            .execute(
                "UPDATE licenses SET level = $1 WHERE id = $2",
                &[&level, &fixture.id("license_id")],
            )
            .await
            .expect("change the level");
        let got = require_total_license_or_refuse(state, with_total, refusal).await;
        match (passes, got) {
            (true, Ok(())) => {}
            (false, Err(e)) => assert_eq!(
                shape(e),
                (403, 0x000D_0032, refusal.to_string(), None),
                "{level}"
            ),
            (_, other) => panic!("{level}: {:?}", other.map_err(shape)),
        }
    }
    // an ended licence is no licence: Free
    direct
        .execute(
            "UPDATE licenses SET level = 'Total', end_date = '2000-01-01' WHERE id = $1",
            &[&fixture.id("license_id")],
        )
        .await
        .expect("end the licence");
    let err = require_total_license_or_refuse(state, with_total, refusal)
        .await
        .expect_err("ended");
    assert_eq!(shape(err).0, 403);
    // a lookup that FAILS is the 503 of the outage contract with its text and the transient Retry-After
    direct
        .batch_execute("UPDATE licenses SET end_date = '2099-12-31' WHERE true")
        .await
        .expect("restore");
    app.state
        .business_db
        .get()
        .await
        .expect("a connection")
        .batch_execute("SET statement_timeout = '500ms'")
        .await
        .expect("set the statement timeout");
    direct
        .batch_execute("BEGIN; LOCK TABLE server_license_assignments IN ACCESS EXCLUSIVE MODE")
        .await
        .expect("lock the assignments");
    let failed = require_total_license_or_refuse(state, with_total, refusal).await;
    direct
        .batch_execute("ROLLBACK")
        .await
        .expect("release the lock");
    assert_eq!(
        shape(failed.expect_err("a failed lookup is not Free")),
        (
            503,
            0x000D_0047,
            "license level temporarily unavailable".to_string(),
            Some(5)
        )
    );
}

// ----------------------------------------------------------------------------------------------- the source scans

/// The scans of production code cut a file at its FIRST column-0 `#[cfg(test)]` (`vezha33_f2_tests/qa_f2.rs`, which reads the
/// top-level file of every production module for the test-only `unconnected()` pool, and others: decision of VEZHA-34 D3a2,
/// "test modules at the END of each file"). D4 first put `#[cfg(test)] pub(crate) use ..;` (the re-exports that keep the test
/// paths) at the TOP of four files, which hid the rest of each file from those scans. After the first `#[cfg(test)]` of these
/// files only test items may follow: a re-export, the tests module.
#[test]
fn qa_d4_nothing_but_test_items_follow_the_first_cfg_test_of_the_files_d4_touched() {
    let files: [(&str, &str); 4] = [
        ("client_ip.rs", include_str!("client_ip.rs")),
        ("owner_standing.rs", include_str!("owner_standing.rs")),
        (
            "incident_visibility.rs",
            include_str!("incident_visibility.rs"),
        ),
        ("ip_stick.rs", include_str!("ip_stick.rs")),
    ];
    for (name, text) in files {
        let text = text.replace("\r\n", "\n");
        let at = text
            .find("\n#[cfg(test)]\n")
            .unwrap_or_else(|| panic!("{name} has no #[cfg(test)] item"));
        let production = &text[..at];
        // the scan's view must be the whole production file: every item kind is in it
        for item in [
            "pub(crate) fn ",
            "pub(crate) const ",
            "pub(crate) async fn ",
            "impl ",
            "pub(crate) struct ",
            "pub(crate) trait ",
        ] {
            let whole = text.matches(&format!("\n{item}")).count();
            let seen = production.matches(&format!("\n{item}")).count();
            assert_eq!(
                whole, seen,
                "{name}: {whole} `{item}` items in the file, the scan that cuts at the first #[cfg(test)] sees {seen}"
            );
        }
        for line in text[at..].lines().skip(1) {
            let allowed = line.is_empty()
                || line.starts_with(' ')
                || line.starts_with("//")
                || line.starts_with('}')
                || line.starts_with("#[cfg(test)]")
                || line.starts_with("pub(crate) use ")
                || line.starts_with("mod tests {");
            assert!(
                allowed,
                "{name}: production code after the first #[cfg(test)]: {line}"
            );
        }
    }
}
