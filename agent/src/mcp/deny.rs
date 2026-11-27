//! The deny-list of the file engine (VEZHA-25 A2, orchestrator decision Q6): paths and names an MCP
//! client never reads, whatever the roots say. "The deny-list wins": a root of `/etc` is allowed, its
//! `shadow` is not.
//!
//! Pure functions on path COMPONENTS (bytes: a Linux name is not necessarily UTF-8), no file system
//! access. The engine calls [`denied`] on the RESOLVED path of an opened file (canonicalise first, then
//! match: an alias such as `notes -> .ssh/id_rsa` is judged by what it resolves to) and, as a second
//! line, on the path as requested (so a name that is denied lexically is denied also when it does not
//! exist, which makes "denied" independent of existence).
//!
//! Matching is ASCII case-insensitive: a case-folding file system (ext4 casefold, vfat, a mounted NTFS
//! volume) can reach `.SSH` through `.ssh`, and the cost of a false positive is a refused read.

/// Whole subtrees, as component lists from the file system root. `/proc/*/environ` is inside `/proc`.
const PREFIXES: &[&[&str]] = &[
    &["proc"],
    &["sys"],
    &["dev"],
    &["etc", "vezha"],
    &["var", "lib", "vezha"],
    &["etc", "shadow"],
    &["etc", "shadow-"],
    &["etc", "gshadow"],
    &["etc", "gshadow-"],
    &["etc", "sudoers"],
    &["etc", "sudoers.d"],
    &["etc", "ssl", "private"],
    &["etc", "ssh"], // host private keys live here; the public config is not worth the risk
];

/// A directory name that denies everything below it (any depth).
const DIR_COMPONENTS: &[&str] = &[".ssh", ".gnupg", ".aws", ".kube", ".azure"];

/// Two adjacent components `a/b`, anywhere in the path.
const PAIRS: &[(&str, &str)] = &[(".docker", "config.json"), (".config", "gcloud")];

/// A file name, exactly.
const NAMES: &[&str] = &[
    ".netrc",
    ".pgpass",
    ".git-credentials",
    ".npmrc",
    ".pypirc",
    ".bash_history",
    ".zsh_history",
    ".sh_history",
    ".mysql_history",
    ".psql_history",
    ".rediscli_history",
    "kubeconfig",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "id_ecdsa_sk",
    "id_ed25519_sk",
];

/// A file name with this suffix.
const SUFFIXES: &[&str] = &[
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".kdbx",
    ".ppk",
    ".jks",
    ".keystore",
];

/// The path (absolute, as components without the leading separator) is on the deny-list.
/// `extra_prefixes` are subtrees added by the caller (the agent's own configuration file and data).
pub fn denied(components: &[&[u8]], extra_prefixes: &[Vec<Vec<u8>>]) -> bool {
    if components.is_empty() {
        return false;
    }
    for prefix in PREFIXES {
        if starts_with_folded(components, prefix.iter().map(|s| s.as_bytes())) {
            return true;
        }
    }
    for prefix in extra_prefixes {
        if starts_with_folded(components, prefix.iter().map(Vec::as_slice)) {
            return true;
        }
    }
    for (index, component) in components.iter().enumerate() {
        if DIR_COMPONENTS
            .iter()
            .any(|d| component.eq_ignore_ascii_case(d.as_bytes()))
        {
            return true;
        }
        if let Some(next) = components.get(index + 1) {
            if PAIRS.iter().any(|(a, b)| {
                component.eq_ignore_ascii_case(a.as_bytes())
                    && next.eq_ignore_ascii_case(b.as_bytes())
            }) {
                return true;
            }
        }
    }
    match components.last() {
        Some(name) => name_denied(name),
        None => false,
    }
}

/// The file NAME alone is on the deny-list (what a hard link or a listing entry can be judged by).
pub fn name_denied(name: &[u8]) -> bool {
    if name.len() >= 4 && name[..4].eq_ignore_ascii_case(b".env") {
        return true; // .env, .env.local, .envrc
    }
    if NAMES
        .iter()
        .any(|n| name.eq_ignore_ascii_case(n.as_bytes()))
    {
        return true;
    }
    if SUFFIXES.iter().any(|s| {
        name.len() >= s.len() && name[name.len() - s.len()..].eq_ignore_ascii_case(s.as_bytes())
    }) {
        return true;
    }
    // private SSH host keys: ssh_host_rsa_key, ssh_host_ed25519_key (the .pub files are public)
    if name.len() > 9 && name[..9].eq_ignore_ascii_case(b"ssh_host_") {
        let lower = name.to_ascii_lowercase();
        return !lower.ends_with(b".pub");
    }
    // id_rsa.bak, id_ed25519~, id_rsa_old: a private key with a suffix (not the .pub)
    for stem in ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"] {
        if name.len() > stem.len() && name[..stem.len()].eq_ignore_ascii_case(stem.as_bytes()) {
            let lower = name.to_ascii_lowercase();
            if !lower.ends_with(b".pub") {
                return true;
            }
        }
    }
    false
}

fn starts_with_folded<'a>(components: &[&[u8]], prefix: impl Iterator<Item = &'a [u8]>) -> bool {
    let mut seen = 0usize;
    for (index, want) in prefix.enumerate() {
        match components.get(index) {
            Some(have) if have.eq_ignore_ascii_case(want) => seen += 1,
            _ => return false,
        }
    }
    seen > 0
}

/// A private key in the first bytes of a text: `-----BEGIN ... PRIVATE KEY-----` (RSA, EC, DSA, OPENSSH,
/// ENCRYPTED, PGP) or a PuTTY key file. Case-sensitive, as the formats are.
pub fn looks_like_private_key(text: &[u8]) -> bool {
    const BEGIN: &[u8] = b"-----BEGIN ";
    const PRIVATE: &[u8] = b"PRIVATE KEY";
    const PUTTY: &[u8] = b"PuTTY-User-Key-File-";
    if find(text, PUTTY).is_some() {
        return true;
    }
    let mut from = 0usize;
    while let Some(at) = find(&text[from..], BEGIN) {
        let start = from + at + BEGIN.len();
        // the armor line is short ("OPENSSH PRIVATE KEY-----"): look at the next 40 bytes only
        let end = (start + 40).min(text.len());
        if find(&text[start..end], PRIVATE).is_some() {
            return true;
        }
        from = start;
    }
    false
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}
