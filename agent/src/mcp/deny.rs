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
//! Matching is ASCII case-insensitive and ignores trailing dots and spaces of a component: a
//! case-folding file system (ext4 casefold, vfat, a mounted NTFS volume) can reach `.SSH` through
//! `.ssh` and `.ssh.` through `.ssh`, and the cost of a false positive is a refused read.

/// The deny-list as DATA, in one place: every rule of [`denied`] reads this table and nothing else.
///
/// policy: owner may extend. Add an entry here (and one line in the table-driven test of this module
/// and in `TESTING.md`); no code changes. Names are compared ASCII case-insensitively, without trailing
/// dots and spaces.
pub struct Table {
    /// Whole subtrees, as component lists from the file system root. `/proc/*/environ` is inside
    /// `/proc`.
    pub subtrees: &'static [&'static [&'static str]],
    /// A directory name that denies everything below it (any depth).
    pub dir_components: &'static [&'static str],
    /// Two adjacent components `a/b`, anywhere in the path.
    pub pairs: &'static [(&'static str, &'static str)],
    /// A file name, exactly.
    pub names: &'static [&'static str],
    /// A file name that starts with this and is not a `.pub` file (private key stems).
    pub key_prefixes: &'static [&'static str],
    /// A file name that starts with this.
    pub name_prefixes: &'static [&'static str],
    /// A file name that ends with this.
    pub name_suffixes: &'static [&'static str],
    /// A file name that starts with the first and ends with the second (`secrets*.json`).
    pub name_globs: &'static [(&'static str, &'static str)],
    /// A name that starts with this denies a DIRECTORY component too (`.envs/.production/.django`,
    /// `.env/` as a virtualenv): the `.env*` rule applies to every component of a path, not only the
    /// last.
    pub component_prefixes: &'static [&'static str],
}

/// policy: owner may extend
pub const TABLE: Table = Table {
    subtrees: &[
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
        &["etc", "kubernetes"],
        &["etc", "wireguard"],
        &["etc", "openvpn"],
        &["etc", "letsencrypt"],
        &["var", "lib", "docker"],
        &["var", "lib", "kubelet"],
        &["var", "lib", "cloud"],
        &["root", ".bash_history"],
        // TL review F1 (VEZHA-25 A2): credential files a root agent could still serve
        &["etc", "security", "opasswd"],
        &["etc", "mysql", "debian.cnf"],
        &["etc", "pki", "tls", "private"],
        &["etc", "pki", "CA", "private"],
        &["etc", "ipsec.secrets"],
        &["etc", "ipsec.d", "private"],
        &["etc", "docker", "key.json"],
        &["etc", "rancher"],
        &["etc", "containers", "auth.json"],
        &["run", "secrets"],
        &["var", "run", "secrets"],
        &["var", "backups"], // Debian keeps shadow.bak and gshadow.bak here
    ],
    dir_components: &[".ssh", ".gnupg", ".aws", ".kube", ".azure"],
    pairs: &[(".docker", "config.json"), (".config", "gcloud")],
    names: &[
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
        "wp-config.php",
        ".htpasswd",
        ".my.cnf",
        ".vault-token",
        "credentials",
        "shadow.bak",
        "gshadow.bak",
        "shadow.dpkg-old",
        "shadow~",
    ],
    // ssh_host_rsa_key (the .pub files are public); id_rsa.bak, id_ed25519~, id_rsa_old
    key_prefixes: &["ssh_host_", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"],
    name_prefixes: &[".env", "terraform.tfstate"],
    name_suffixes: &[
        ".pem",
        ".key",
        ".p12",
        ".pfx",
        ".kdbx",
        ".ppk",
        ".jks",
        ".keystore",
        ".tfvars",
        ".keytab",
        ".ovpn",
        "_history",
        ".secret",
        ".secrets",
    ],
    name_globs: &[
        ("secrets", ".yml"),
        ("secrets", ".yaml"),
        ("secrets", ".json"),
        ("service-account", ".json"),
    ],
    component_prefixes: &[".env"],
};

/// The component without its trailing dots and spaces (`.ssh.` and `.ssh ` are `.ssh` on a file
/// system that strips them).
fn trimmed(component: &[u8]) -> &[u8] {
    let mut end = component.len();
    while end > 0 && (component[end - 1] == b'.' || component[end - 1] == b' ') {
        end -= 1;
    }
    &component[..end]
}

// The three comparisons below take a component that was already [`trimmed`] (once per component: a
// listing judges a million names).
fn eq(a: &[u8], b: &str) -> bool {
    a.eq_ignore_ascii_case(b.as_bytes())
}

fn starts(a: &[u8], prefix: &str) -> bool {
    a.len() >= prefix.len() && a[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

fn ends(a: &[u8], suffix: &str) -> bool {
    a.len() >= suffix.len() && a[a.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
}

/// The path (absolute, as components without the leading separator) is on the deny-list.
/// `extra_prefixes` are subtrees added by the caller (the agent's own configuration file and data).
pub fn denied(components: &[&[u8]], extra_prefixes: &[Vec<Vec<u8>>]) -> bool {
    if components.is_empty() {
        return false;
    }
    for prefix in TABLE.subtrees {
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
        let t = trimmed(component);
        if TABLE.dir_components.iter().any(|d| eq(t, d)) {
            return true;
        }
        if TABLE.component_prefixes.iter().any(|p| starts(t, p)) {
            return true;
        }
        if let Some(next) = components.get(index + 1) {
            let next = trimmed(next);
            if TABLE.pairs.iter().any(|(a, b)| eq(t, a) && eq(next, b)) {
                return true;
            }
        }
    }
    match components.last() {
        Some(name) => name_denied(name),
        None => false,
    }
}

/// The names of ONE directory judged cheaply: `denied(dir + name)` for a directory that is not itself
/// denied, with everything that depends on the directory worked out once (a listing judges up to a
/// million names, a page at a time). Built by [`ChildJudge::new`]; the unit test compares it with
/// [`denied`] on every table entry.
pub struct ChildJudge {
    /// Names that complete a denied subtree directly below the directory (`shadow` in `/etc`).
    completes_subtree: Vec<Vec<u8>>,
    /// The second name of a denied pair whose first name is the directory's own (`gcloud` in `.config`).
    completes_pair: Vec<&'static str>,
}

impl ChildJudge {
    /// `dir`: the components of the directory (not itself denied).
    pub fn new(dir: &[&[u8]], extra_prefixes: &[Vec<Vec<u8>>]) -> Self {
        // the last name of a subtree whose other names are exactly this directory
        fn below(dir: &[&[u8]], subtree: &[&[u8]]) -> Option<Vec<u8>> {
            let (last, head) = subtree.split_last()?;
            let same = head.len() == dir.len()
                && head
                    .iter()
                    .zip(dir)
                    .all(|(want, have)| trimmed(have).eq_ignore_ascii_case(want));
            same.then(|| last.to_vec())
        }
        let mut completes_subtree = Vec::new();
        for subtree in TABLE.subtrees {
            let parts: Vec<&[u8]> = subtree.iter().map(|s| s.as_bytes()).collect();
            completes_subtree.extend(below(dir, &parts));
        }
        for subtree in extra_prefixes {
            let parts: Vec<&[u8]> = subtree.iter().map(Vec::as_slice).collect();
            completes_subtree.extend(below(dir, &parts));
        }
        let own = dir.last().map(|d| trimmed(d));
        let completes_pair = TABLE
            .pairs
            .iter()
            .filter(|(first, _)| own.is_some_and(|d| eq(d, first)))
            .map(|(_, second)| *second)
            .collect();
        Self {
            completes_subtree,
            completes_pair,
        }
    }

    /// `denied(dir + [name])`.
    pub fn denied(&self, name: &[u8]) -> bool {
        let t = trimmed(name);
        self.completes_subtree
            .iter()
            .any(|n| t.eq_ignore_ascii_case(n))
            || TABLE.dir_components.iter().any(|d| eq(t, d))
            || TABLE.component_prefixes.iter().any(|p| starts(t, p))
            || self.completes_pair.iter().any(|second| eq(t, second))
            || name_denied_trimmed(t)
    }
}

/// The file NAME alone is on the deny-list (what a hard link or a listing entry can be judged by).
pub fn name_denied(name: &[u8]) -> bool {
    name_denied_trimmed(trimmed(name))
}

fn name_denied_trimmed(t: &[u8]) -> bool {
    if TABLE.names.iter().any(|n| eq(t, n))
        || TABLE.name_prefixes.iter().any(|p| starts(t, p))
        || TABLE.name_suffixes.iter().any(|s| ends(t, s))
        || TABLE
            .name_globs
            .iter()
            .any(|(p, s)| t.len() >= p.len() + s.len() && starts(t, p) && ends(t, s))
    {
        return true;
    }
    // private keys with a stem: not the .pub (public) files
    TABLE
        .key_prefixes
        .iter()
        .any(|p| starts(t, p) && !ends(t, ".pub"))
}

fn starts_with_folded<'a>(components: &[&[u8]], prefix: impl Iterator<Item = &'a [u8]>) -> bool {
    let mut seen = 0usize;
    for (index, want) in prefix.enumerate() {
        match components.get(index) {
            Some(have) if trimmed(have).eq_ignore_ascii_case(want) => seen += 1,
            _ => return false,
        }
    }
    seen > 0
}

// ── the content sniff ──────────────────────────────────────────────────────────────────────────────

/// A secret in a window of text: a private key armor line (`-----BEGIN ... PRIVATE KEY-----`, RSA, EC,
/// DSA, OPENSSH, ENCRYPTED, PGP, and the `-----END ... PRIVATE KEY-----` line alone), a PuTTY key file,
/// an AWS access key id with a secret-key shaped string next to it, a WireGuard `PrivateKey = <key>`, an
/// age `AGE-SECRET-KEY-1...`, a JSON `"private_key":` member. Case-sensitive, as the formats are. A
/// window with NUL bytes (UTF-16 text, a binary read with `allow_binary`) is looked at a second time
/// with the NULs removed, which turns UTF-16 of ASCII text (either byte order, either alignment) into
/// that text.
///
/// The caller gives the window as wide as it can (the chunk and up to 16 KiB before it), see the
/// engine's look-behind. Residual: a key whose header is farther than that before the chunk.
pub fn looks_like_private_key(text: &[u8]) -> bool {
    if sniff(text) {
        return true;
    }
    if text.contains(&0) {
        let stripped: Vec<u8> = text.iter().copied().filter(|b| *b != 0).collect();
        return sniff(&stripped);
    }
    false
}

/// One pass over the window: only a byte that can start a pattern (`-`, `P`, `A`, `"`) is looked at
/// (a chunk read with its 16 KiB look-behind is scanned on every read).
fn sniff(text: &[u8]) -> bool {
    for (at, byte) in text.iter().enumerate() {
        let hit = match byte {
            b'-' => pem_marker_at(&text[at..]),
            b'P' => {
                text[at..].starts_with(b"PuTTY-User-Key-File-") || wireguard_key_at(&text[at..])
            }
            b'A' => age_key_at(&text[at..]) || aws_key_pair_at(text, at),
            b'"' => json_private_key_at(&text[at..]),
            _ => false,
        };
        if hit {
            return true;
        }
    }
    false
}

/// `-----BEGIN ` or `-----END ` followed within 40 bytes by `PRIVATE KEY`: the armor line is short
/// ("OPENSSH PRIVATE KEY-----").
fn pem_marker_at(rest: &[u8]) -> bool {
    let after = match rest
        .strip_prefix(b"-----BEGIN ")
        .or_else(|| rest.strip_prefix(b"-----END "))
    {
        Some(after) => after,
        None => return false,
    };
    find(&after[..after.len().min(40)], b"PRIVATE KEY").is_some()
}

fn is_b64(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'+' || b == b'/'
}

/// `AKIA` + 16 upper-case letters or digits (an AWS access key id) with, within 250 bytes either way, a
/// 40-character base64-alphabet string of mixed case with a digit (the secret access key). A key id
/// alone is an identifier, not a secret.
fn aws_key_pair_at(text: &[u8], id: usize) -> bool {
    let tail = &text[id..];
    if !tail.starts_with(b"AKIA") {
        return false;
    }
    let tail = &tail[4..];
    let boundary_before = id == 0 || !text[id - 1].is_ascii_alphanumeric();
    let shape = tail.len() >= 16
        && tail[..16]
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        && tail.get(16).is_none_or(|b| !b.is_ascii_alphanumeric());
    if !(boundary_before && shape) {
        return false;
    }
    let lo = id.saturating_sub(250);
    let hi = (id + 20 + 250).min(text.len());
    let mut i = lo;
    while i < hi {
        if !is_b64(text[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < text.len() && is_b64(text[i]) {
            i += 1;
        }
        let run = &text[start..i];
        let overlaps_id = start < id + 20 && i > id;
        if run.len() == 40
            && !overlaps_id
            && run.iter().any(u8::is_ascii_uppercase)
            && run.iter().any(u8::is_ascii_lowercase)
            && run.iter().any(u8::is_ascii_digit)
        {
            return true;
        }
    }
    false
}

/// `PrivateKey = ` and 43 base64 characters and `=` (a WireGuard key: 32 bytes), at the start of `rest`.
fn wireguard_key_at(rest: &[u8]) -> bool {
    let Some(after) = rest.strip_prefix(b"PrivateKey") else {
        return false;
    };
    let blank = |b: &u8| *b == b' ' || *b == b'\t';
    let mut i = 0usize;
    while after.get(i).is_some_and(blank) {
        i += 1;
    }
    if after.get(i) != Some(&b'=') {
        return false;
    }
    i += 1;
    while after.get(i).is_some_and(blank) {
        i += 1;
    }
    after
        .get(i..i + 44)
        .is_some_and(|k| k[..43].iter().all(|b| is_b64(*b)) && k[43] == b'=')
}

/// `AGE-SECRET-KEY-1` and at least 20 characters of the bech32 alphabet (upper case here).
fn age_key_at(rest: &[u8]) -> bool {
    let Some(after) = rest.strip_prefix(b"AGE-SECRET-KEY-1") else {
        return false;
    };
    after
        .iter()
        .take_while(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        .count()
        >= 20
}

/// A JSON member named `private_key` (`"private_key": ...`, also with escaped quotes).
fn json_private_key_at(rest: &[u8]) -> bool {
    let Some(after) = rest.strip_prefix(b"\"private_key") else {
        return false;
    };
    let mut i = 0usize;
    if after.first() == Some(&b'\\') {
        i += 1;
    }
    if after.get(i) != Some(&b'"') {
        return false;
    }
    i += 1;
    while after.get(i).is_some_and(|b| b.is_ascii_whitespace()) {
        i += 1;
    }
    after.get(i) == Some(&b':')
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}
