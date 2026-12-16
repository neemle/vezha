//! VEZHA-29 S-RAW-12b: a permanent source scan. `get_result` (and its `.optional()` / `.first()` kin) on a WRITE statement outside an explicit
//! transaction is refused.
//!
//! Why. diesel-async's `get_result` is `LoadNext`: it takes the FIRST row of the answer and DROPS the stream. What the server sends after
//! the rows of a `RETURNING` statement is read by nobody, and for an AUTOCOMMIT statement that includes the COMMIT: a deferred constraint
//! trigger that raises at COMMIT leaves `get_result` answering `Ok(row)` for a write the server rolled back (S-RAW-12 QA, finding F-1: the
//! write-ahead audit row of an MCP call, `McpStore::insert_audit_row`, answered an id for a row that was never stored, so the call ran with
//! no audit row). A write inside an explicit transaction is immune (its COMMIT is a statement of its own whose error the caller reads);
//! an autocommit write must read the WHOLE stream: `execute` (and its row count) or `get_results`.
//!
//! What it scans: every `.rs` file under `src/` of this crate, comments and string literals blanked. A site is a `.get_result` call (any
//! turbofish; `get_results` is a different, safe method). It is a WRITE when its builder chain (from the start of the expression to the call)
//! names `insert_into(`, `update(`, `delete(`, `.returning(` or `.on_conflict(`, or invokes a crate macro whose body does. It is INSIDE a
//! transaction when an enclosing call is `.transaction(..)` (the adapter's one form: `conn.transaction::<_, E, _>(async |tx| { .. })`) or
//! `.build_transaction()..run(..)`. A write that is neither is refused, unless it is in [`ALLOWED`]: a named, pinned list (file, function,
//! number of sites, the reason). **Limits, written down:** a builder bound to a `let` and read on a later line is not seen (the chain of
//! its `get_result` is the bare name), and a helper that takes the connection as a parameter is judged by where its OWN text is, so a
//! helper called inside a transaction needs an entry in the allow-list. No wall-clock threshold; plain tier (no database).

use std::fs;
use std::path::{Path, PathBuf};

/// The sites allowed to read a write with `get_result` outside a transaction closure of their own text: (file under `src/`, function, number
/// of sites, the reason). They are the HELPERS of a unit: a private function that takes the transaction's connection as a parameter. The
/// claim is CHECKED, not trusted: every call of an allowed function (and of a [`RELAYS`] function) must itself sit inside a transaction
/// closure, or inside another allowed function or relay of the same file, and there must be at least one call. Every entry must still match
/// (a stale entry fails), and the number is pinned. A new entry is a decision, not a fix: the autocommit form is the defect this scan exists
/// for.
const ALLOWED: &[(&str, &str, usize, &str)] = &[
    (
        "mcp_store.rs",
        "insert_token",
        1,
        "the token row of the mint unit: called with the connection of the `conn.transaction` closure of `mint_token`",
    ),
    (
        "policy.rs",
        "bump_policy",
        1,
        "the compare-and-set of a policy save: called inside the `conn.transaction` closure of `store_policy`",
    ),
    (
        "policy.rs",
        "bump_version",
        2,
        "the compare-and-set of a state commit: called by `apply_change` (a relay), which `commit_change` calls inside its `conn.transaction` closure",
    ),
];

/// Functions that only hand the transaction's connection on to an allowed function (no `get_result` of their own): (file, function).
const RELAYS: &[(&str, &str)] = &[("policy.rs", "apply_change")];

#[derive(Debug, Clone, PartialEq, Eq)]
struct Site {
    file: String,
    line: usize,
    function: String,
    write: bool,
    in_transaction: bool,
}

/// `src` with every comment and every string / char literal replaced by spaces (newlines kept): the same length, so offsets agree.
fn blank(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = b.to_vec();
    let mut i = 0;
    let blank_range = |out: &mut Vec<u8>, from: usize, to: usize| {
        for byte in out.iter_mut().take(to).skip(from) {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
    };
    while i < b.len() {
        let c = b[i];
        if c == b'/' && b.get(i + 1) == Some(&b'/') {
            let end = b[i..]
                .iter()
                .position(|&x| x == b'\n')
                .map_or(b.len(), |n| i + n);
            blank_range(&mut out, i, end);
            i = end;
        } else if c == b'/' && b.get(i + 1) == Some(&b'*') {
            let mut depth = 1;
            let mut j = i + 2;
            while j < b.len() && depth > 0 {
                if b[j] == b'/' && b.get(j + 1) == Some(&b'*') {
                    depth += 1;
                    j += 2;
                } else if b[j] == b'*' && b.get(j + 1) == Some(&b'/') {
                    depth -= 1;
                    j += 2;
                } else {
                    j += 1;
                }
            }
            blank_range(&mut out, i, j);
            i = j;
        } else if c == b'r'
            && matches!(b.get(i + 1), Some(b'"' | b'#'))
            && is_raw_string_start(b, i)
        {
            let mut j = i + 1;
            let mut hashes = 0;
            while b.get(j) == Some(&b'#') {
                hashes += 1;
                j += 1;
            }
            j += 1; // the opening quote
            loop {
                if j >= b.len() {
                    break;
                }
                if b[j] == b'"' && (0..hashes).all(|k| b.get(j + 1 + k) == Some(&b'#')) {
                    j += 1 + hashes;
                    break;
                }
                j += 1;
            }
            blank_range(&mut out, i, j);
            i = j;
        } else if c == b'"' {
            let mut j = i + 1;
            while j < b.len() && b[j] != b'"' {
                j += if b[j] == b'\\' { 2 } else { 1 };
            }
            let end = (j + 1).min(b.len());
            blank_range(&mut out, i, end);
            i = end;
        } else if c == b'\'' {
            // a char literal ('x', '\n', '\u{..}') or a lifetime ('a): only the first is blanked
            let close = if b.get(i + 1) == Some(&b'\\') {
                b[i + 2..]
                    .iter()
                    .position(|&x| x == b'\'')
                    .map(|n| i + 2 + n)
            } else {
                // one char (possibly multi-byte) then a quote
                let len = std::str::from_utf8(&b[i + 1..])
                    .ok()
                    .and_then(|s| s.chars().next())
                    .map_or(0, char::len_utf8);
                (len > 0 && b.get(i + 1 + len) == Some(&b'\'')).then_some(i + 1 + len)
            };
            if let Some(close) = close {
                blank_range(&mut out, i, close + 1);
                i = close + 1;
            } else {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    String::from_utf8(out).expect("blanking keeps the text valid UTF-8")
}

/// `r"` / `r#"` begins a raw string only when the `r` does not end an identifier.
fn is_raw_string_start(b: &[u8], i: usize) -> bool {
    if i > 0 && (b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_') {
        return false;
    }
    let mut j = i + 1;
    while b.get(j) == Some(&b'#') {
        j += 1;
    }
    b.get(j) == Some(&b'"')
}

fn is_word_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// Whether `word` occurs in `text` as a whole identifier, followed (after blanks) by `next` when given.
fn has_word(text: &str, word: &str, next: Option<u8>) -> bool {
    let b = text.as_bytes();
    let mut from = 0;
    while let Some(at) = text[from..].find(word) {
        let start = from + at;
        let end = start + word.len();
        from = end;
        if start > 0 && is_word_byte(b[start - 1]) {
            continue;
        }
        if end < b.len() && is_word_byte(b[end]) {
            continue;
        }
        match next {
            None => return true,
            Some(n) => {
                let mut k = end;
                while k < b.len() && b[k].is_ascii_whitespace() {
                    k += 1;
                }
                if b.get(k) == Some(&n) {
                    return true;
                }
            }
        }
    }
    false
}

/// Whether a builder chain is a write statement (`macros` are the crate's macros whose body is one).
fn is_write(chain: &str, macros: &[String]) -> bool {
    has_word(chain, "insert_into", Some(b'('))
        || has_word(chain, "update", Some(b'('))
        || has_word(chain, "delete", Some(b'('))
        || has_word(chain, "returning", Some(b'('))
        || has_word(chain, "on_conflict", Some(b'('))
        || macros.iter().any(|name| has_word(chain, name, Some(b'!')))
}

/// The names of the `macro_rules!` of `code` whose body holds a write builder.
fn write_macros(code: &str) -> Vec<String> {
    let b = code.as_bytes();
    let mut names = Vec::new();
    let mut from = 0;
    while let Some(at) = code[from..].find("macro_rules!") {
        let after = from + at + "macro_rules!".len();
        from = after;
        let mut k = after;
        while k < b.len() && b[k].is_ascii_whitespace() {
            k += 1;
        }
        let name_start = k;
        while k < b.len() && is_word_byte(b[k]) {
            k += 1;
        }
        let name = &code[name_start..k];
        while k < b.len() && b[k].is_ascii_whitespace() {
            k += 1;
        }
        let Some(&open) = b.get(k) else { break };
        let close = match open {
            b'{' => b'}',
            b'(' => b')',
            b'[' => b']',
            _ => continue,
        };
        let mut depth = 0usize;
        let mut end = k;
        for (n, &c) in b[k..].iter().enumerate() {
            if c == open {
                depth += 1;
            } else if c == close {
                depth -= 1;
                if depth == 0 {
                    end = k + n;
                    break;
                }
            }
        }
        if is_write(&code[k..end], &[]) && !name.is_empty() {
            names.push(name.to_string());
        }
    }
    names
}

/// The start of the expression whose last call is at `at`: walk back over balanced brackets until an unmatched opener, a `;`, a binding `=`
/// or a match arm `=>` at the top level.
fn chain_start(code: &str, at: usize) -> usize {
    let b = code.as_bytes();
    let mut depth = 0usize;
    let mut i = at;
    while i > 0 {
        let c = b[i - 1];
        match c {
            b')' | b']' | b'}' => depth += 1,
            b'(' | b'[' | b'{' => {
                if depth == 0 {
                    return i;
                }
                depth -= 1;
            }
            b';' if depth == 0 => return i,
            b'=' if depth == 0 => {
                let before = if i >= 2 { b[i - 2] } else { b' ' };
                let after = b.get(i).copied().unwrap_or(b' ');
                // `==`, `!=`, `<=`, `>=` are comparisons; `=>` is a match arm (the arrow's `=`); a lone `=` binds
                if !matches!(before, b'=' | b'!' | b'<' | b'>') && after != b'=' {
                    return i;
                }
            }
            _ => {}
        }
        i -= 1;
    }
    0
}

/// The method named just before the `(` at `open` (`foo::<A, B>(` -> `foo`), if any.
fn method_before(code: &str, open: usize) -> Option<String> {
    let b = code.as_bytes();
    let mut i = open;
    while i > 0 && b[i - 1].is_ascii_whitespace() {
        i -= 1;
    }
    if i > 0 && b[i - 1] == b'>' {
        // a turbofish: skip back to its `<`
        let mut depth = 0usize;
        while i > 0 {
            match b[i - 1] {
                b'>' => depth += 1,
                b'<' => {
                    depth -= 1;
                    if depth == 0 {
                        i -= 1;
                        break;
                    }
                }
                _ => {}
            }
            i -= 1;
        }
        if i >= 2 && &b[i - 2..i] == b"::" {
            i -= 2;
        }
    }
    let end = i;
    while i > 0 && is_word_byte(b[i - 1]) {
        i -= 1;
    }
    (i < end).then(|| code[i..end].to_string())
}

/// Whether the text at `at` sits inside a transaction closure of the adapter's forms.
fn in_transaction(code: &str, at: usize) -> bool {
    let b = code.as_bytes();
    let mut depth = 0usize;
    let mut i = at;
    while i > 0 {
        match b[i - 1] {
            b')' | b']' | b'}' => depth += 1,
            b'(' | b'[' | b'{' => {
                if depth > 0 {
                    depth -= 1;
                } else if b[i - 1] == b'(' {
                    match method_before(code, i - 1).as_deref() {
                        Some("transaction") => return true,
                        Some("run") => {
                            let start = chain_start(code, i - 1);
                            if has_word(&code[start..i - 1], "build_transaction", Some(b'(')) {
                                return true;
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        i -= 1;
    }
    false
}

/// The function whose text holds `at` (the nearest `fn name` before it).
fn enclosing_fn(code: &str, at: usize) -> String {
    let mut best = String::from("<none>");
    let b = code.as_bytes();
    let mut from = 0;
    while let Some(found) = code[from..at].find("fn ") {
        let start = from + found;
        from = start + 3;
        if start > 0 && is_word_byte(b[start - 1]) {
            continue;
        }
        let mut k = start + 3;
        while k < b.len() && b[k].is_ascii_whitespace() {
            k += 1;
        }
        let name_start = k;
        while k < b.len() && is_word_byte(b[k]) {
            k += 1;
        }
        if k > name_start {
            best = code[name_start..k].to_string();
        }
    }
    best
}

/// Every `.get_result` site of `src`.
fn scan(file: &str, src: &str, macros: &[String]) -> Vec<Site> {
    let code = blank(src);
    let b = code.as_bytes();
    let mut sites = Vec::new();
    let mut from = 0;
    while let Some(found) = code[from..].find("get_result") {
        let start = from + found;
        let end = start + "get_result".len();
        from = end;
        // the whole word `get_result` (not `get_results`, not `my_get_result`), as a method call
        if start > 0 && is_word_byte(b[start - 1]) {
            continue;
        }
        if end < b.len() && is_word_byte(b[end]) {
            continue;
        }
        let mut k = start;
        while k > 0 && b[k - 1].is_ascii_whitespace() {
            k -= 1;
        }
        if k == 0 || b[k - 1] != b'.' {
            continue;
        }
        let dot = k - 1;
        let chain = &code[chain_start(&code, dot)..dot];
        sites.push(Site {
            file: file.to_string(),
            line: code[..start].bytes().filter(|&c| c == b'\n').count() + 1,
            function: enclosing_fn(&code, start),
            write: is_write(chain, macros),
            in_transaction: in_transaction(&code, dot),
        });
    }
    sites
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
        .map(|e| e.expect("a directory entry").path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The (file under `src/`, text) of every `.rs` file of the crate.
fn crate_texts() -> Vec<(String, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&root, &mut files);
    assert!(
        files.len() > 20,
        "the scan found only {} files under src/",
        files.len()
    );
    let texts: Vec<(String, String)> = files
        .iter()
        .map(|p| {
            let name = p
                .strip_prefix(&root)
                .expect("under src")
                .to_string_lossy()
                .replace('\\', "/");
            (
                name,
                fs::read_to_string(p).unwrap_or_else(|e| panic!("{}: {e}", p.display())),
            )
        })
        .collect();
    texts
}

/// Every site of every file under `src/`, the macros being the crate's own.
fn crate_sites(texts: &[(String, String)]) -> Vec<Site> {
    let mut macros: Vec<String> = Vec::new();
    for (_, text) in texts {
        macros.extend(write_macros(&blank(text)));
    }
    macros.sort();
    macros.dedup();
    texts
        .iter()
        .flat_map(|(name, text)| scan(name, text, &macros))
        .collect()
}

/// Every CALL of the function `name` in `code` (`name(`, not its definition): the offset of each.
fn calls_of(code: &str, name: &str) -> Vec<usize> {
    let b = code.as_bytes();
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(found) = code[from..].find(name) {
        let start = from + found;
        let end = start + name.len();
        from = end;
        if (start > 0 && is_word_byte(b[start - 1])) || (end < b.len() && is_word_byte(b[end])) {
            continue;
        }
        let mut k = end;
        while k < b.len() && b[k].is_ascii_whitespace() {
            k += 1;
        }
        if b.get(k) != Some(&b'(') {
            continue;
        }
        let mut p = start;
        while p > 0 && b[p - 1].is_ascii_whitespace() {
            p -= 1;
        }
        if p >= 2 && &b[p - 2..p] == b"fn" && (p == 2 || !is_word_byte(b[p - 3])) {
            continue; // the definition
        }
        out.push(start);
    }
    out
}

/// The problems with the claim of the allow-list: a helper called from outside a transaction (or not at all).
fn helper_problems(texts: &[(String, String)]) -> Vec<String> {
    let helpers: Vec<(&str, &str)> = ALLOWED
        .iter()
        .map(|(f, n, _, _)| (*f, *n))
        .chain(RELAYS.iter().copied())
        .collect();
    let mut problems = Vec::new();
    for (file, name) in &helpers {
        let Some((_, text)) = texts.iter().find(|(f, _)| f == file) else {
            problems.push(format!("{file}: no such file for the helper {name}"));
            continue;
        };
        let code = blank(text);
        let calls = calls_of(&code, name);
        if calls.is_empty() {
            problems.push(format!(
                "{file}: the helper {name} has no call: a stale entry"
            ));
        }
        for at in calls {
            let line = code[..at].bytes().filter(|&c| c == b'\n').count() + 1;
            let inside = in_transaction(&code, at);
            let caller = enclosing_fn(&code, at);
            let by_helper = helpers.iter().any(|(f, n)| f == file && *n == caller);
            if !inside && !by_helper {
                problems.push(format!(
                    "{file}:{line}: the helper {name} is called from fn {caller}, which is neither a transaction closure nor another allowed helper"
                ));
            }
        }
    }
    problems
}

#[test]
fn no_write_is_read_with_get_result_outside_a_transaction() {
    let texts = crate_texts();
    let sites = crate_sites(&texts);
    // the scan sees the adapter: it has dozens of `get_result` sites, writes among them (a scan that finds none has lost its eyes)
    let writes: Vec<&Site> = sites.iter().filter(|s| s.write).collect();
    for site in &writes {
        eprintln!(
            "write site {}:{} fn {} {}",
            site.file,
            site.line,
            site.function,
            if site.in_transaction {
                "in a transaction"
            } else {
                "outside a transaction closure of its own text"
            }
        );
    }
    assert!(
        sites.len() > 25 && writes.len() > 6,
        "the scan found {} sites and {} writes: it no longer sees the adapter",
        sites.len(),
        writes.len()
    );
    let exposed: Vec<&Site> = writes
        .iter()
        .copied()
        .filter(|s| !s.in_transaction)
        .collect();
    let mut problems = helper_problems(&texts);
    for site in &exposed {
        let allowed = ALLOWED
            .iter()
            .any(|(file, function, _, _)| *file == site.file && *function == site.function);
        if !allowed {
            problems.push(format!(
                "{}:{} (fn {}): `get_result` on a write outside a transaction closure: it takes the first row and drops the stream, so \
                 a COMMIT that fails afterwards is never read; use `get_results` (the whole stream) or `execute`",
                site.file, site.line, site.function
            ));
        }
    }
    for (file, function, count, reason) in ALLOWED {
        let n = exposed
            .iter()
            .filter(|s| s.file == *file && s.function == *function)
            .count();
        if n != *count {
            problems.push(format!(
                "ALLOWED entry ({file}, {function}, {count}, \"{reason}\") matches {n} site(s) now: a stale or changed entry"
            ));
        }
        assert!(!reason.is_empty(), "every entry names its reason");
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn the_allow_list_is_pinned() {
    // an entry is a decision: the list is pinned by name so a new one is a visible edit of THIS test too
    let names: Vec<(&str, &str, usize)> = ALLOWED.iter().map(|(f, n, c, _)| (*f, *n, *c)).collect();
    assert_eq!(
        names,
        vec![
            ("mcp_store.rs", "insert_token", 1),
            ("policy.rs", "bump_policy", 1),
            ("policy.rs", "bump_version", 2),
        ]
    );
    assert_eq!(RELAYS, &[("policy.rs", "apply_change")]);
}

#[test]
fn a_helper_called_outside_a_transaction_is_reported() {
    // the claim of the allow-list is checked on planted text: `helper` is called once inside a transaction and once outside
    let src = r#"
async fn helper(tx: &mut C) { insert_into(t::table).values(x).returning(t::id).get_result::<i64>(tx).await; }
async fn good(conn: &mut Conn) {
    conn.transaction::<i64, E, _>(async |tx| { helper(tx).await }).await
}
async fn bad(conn: &mut Conn) {
    helper(conn).await;
}
"#;
    let code = blank(src);
    let calls = calls_of(&code, "helper");
    assert_eq!(calls.len(), 2, "the definition is not a call");
    assert!(in_transaction(&code, calls[0]));
    assert!(!in_transaction(&code, calls[1]));
    assert_eq!(enclosing_fn(&code, calls[1]), "bad");
}

// ---- the scan itself, on planted texts (a guard that cannot fail is no guard) ----

fn plant(src: &str) -> Vec<Site> {
    let macros = write_macros(&blank(src));
    scan("plant.rs", src, &macros)
}

fn exposed(src: &str) -> usize {
    plant(src)
        .iter()
        .filter(|s| s.write && !s.in_transaction)
        .count()
}

#[test]
fn an_autocommit_insert_with_returning_read_by_get_result_is_flagged() {
    let src = r#"
async fn insert_row(conn: &mut Conn) -> Result<Uuid, RepoError> {
    Ok(diesel::insert_into(audit_log::table)
        .values(&row)
        .returning(audit_log::id)
        .get_result::<Uuid>(conn)
        .await?)
}
"#;
    let sites = plant(src);
    assert_eq!(sites.len(), 1);
    assert!(sites[0].write && !sites[0].in_transaction, "{sites:?}");
    assert_eq!(sites[0].function, "insert_row");
    assert_eq!(sites[0].line, 6);
}

#[test]
fn an_update_and_a_delete_are_flagged_too() {
    assert_eq!(
        exposed(
            "async fn f(c: &mut C) { let v = diesel::update(t::table).set(x).returning(t::id).get_result::<i64>(c).await?; }"
        ),
        1
    );
    assert_eq!(
        exposed(
            "async fn f(c: &mut C) { let v = delete(t::table.filter(a)).returning(t::id).get_result::<i64>(c).await.optional()?; }"
        ),
        1
    );
    assert_eq!(
        exposed(
            "async fn f(c: &mut C) { let v: i64 = insert_into(t::table).values(x).on_conflict(t::id).do_nothing().get_result(c).await?; }"
        ),
        1
    );
}

#[test]
fn the_same_write_inside_a_transaction_closure_is_not_flagged() {
    let src = r#"
async fn f(conn: &mut Conn) -> Result<i64, RepoError> {
    conn.transaction::<i64, RepoError, _>(async |tx: &mut AsyncPgConnection| {
        set_local_timeouts(tx, TxOptions::default()).await?;
        Ok(diesel::insert_into(t::table).values(x).returning(t::id).get_result::<i64>(tx).await?)
    })
    .await
}
"#;
    let sites = plant(src);
    assert_eq!(sites.len(), 1);
    assert!(sites[0].write && sites[0].in_transaction, "{sites:?}");
    // a nested block (a loop, an `if`) inside the closure is still inside
    let nested = r#"
async fn f(conn: &mut Conn) {
    conn
        .transaction::<(), E, _>(async |tx| {
            for _ in 0..3 {
                if x {
                    let id = update(t::table).set(a).returning(t::id).get_result::<i64>(tx).await?;
                }
            }
            Ok(())
        })
        .await
}
"#;
    assert_eq!(exposed(nested), 0);
    // `build_transaction().run(..)` is the other form
    let built = r#"
async fn f(conn: &mut Conn) {
    conn.build_transaction().read_only().repeatable_read().run(|tx| async move {
        insert_into(t::table).values(x).returning(t::id).get_result::<i64>(tx).await
    }.scope_boxed()).await
}
"#;
    assert_eq!(exposed(built), 0);
}

#[test]
fn a_closure_that_is_not_a_transaction_does_not_excuse_a_write() {
    let src = r#"
async fn f(conn: &mut Conn) {
    let go = async |c: &mut Conn| {
        insert_into(t::table).values(x).returning(t::id).get_result::<i64>(c).await
    };
    pool.run(|c| async { 1 }).await;
}
"#;
    assert_eq!(exposed(src), 1);
    // a `.run(` that is not behind `build_transaction()` is no transaction either
    let run = r#"
async fn f(conn: &mut Conn) {
    something.run(|tx| async move {
        update(t::table).set(a).returning(t::id).get_result::<i64>(tx).await
    }).await
}
"#;
    assert_eq!(exposed(run), 1);
}

#[test]
fn a_read_is_not_a_write() {
    let src = r#"
async fn f(conn: &mut Conn) {
    let n: i64 = t::table.filter(t::a.eq(1)).count().get_result(conn).await?;
    let at: OffsetDateTime = diesel::select(database_clock()).get_result(conn).await?;
    let one = t::table.select(t::id).get_result::<i64>(conn).await?;
}
"#;
    let sites = plant(src);
    assert_eq!(sites.len(), 3);
    assert!(sites.iter().all(|s| !s.write), "{sites:?}");
}

#[test]
fn get_results_is_the_safe_form_and_is_not_a_site() {
    let src = "async fn f(c: &mut C) { insert_into(t::table).values(x).returning(t::id).get_results::<i64>(c).await?; }";
    assert!(plant(src).is_empty());
}

#[test]
fn comments_and_strings_are_blanked() {
    let src = r##"
// insert_into(t::table).returning(t::id).get_result(conn)
/// `update(t).returning(id).get_result::<i64>(conn)`
/* delete(t).returning(id).get_result(conn) */
fn f() {
    let text = "insert_into(t).returning(id).get_result(conn)";
    let raw = r#"update(t).returning(id).get_result(conn)"#;
    let c = '"';
    let life: &'static str = "x";
}
"##;
    assert!(plant(src).is_empty(), "{:?}", plant(src));
}

#[test]
fn a_write_hidden_in_a_macro_is_flagged() {
    let src = r#"
macro_rules! take_slot {
    ($day:expr) => {
        diesel::insert_into(t::table).values($day).on_conflict(t::day).do_update().set(t::n.eq(1))
    };
}
macro_rules! read_only {
    ($day:expr) => {
        t::table.filter(t::day.eq($day))
    };
}
async fn f(c: &mut C) {
    let a: i64 = take_slot!(1).returning(t::n).get_result(c).await?;
    let b: i64 = read_only!(1).select(t::n).get_result(c).await?;
}
"#;
    let sites = plant(src);
    assert_eq!(sites.len(), 2);
    assert!(sites[0].write && !sites[1].write, "{sites:?}");
}

#[test]
fn the_chain_stops_at_the_statement_before_it() {
    // the write on the previous statement is not this read's chain
    let src = r#"
async fn f(c: &mut C) {
    insert_into(t::table).values(x).execute(c).await?;
    let n: i64 = t::table.count().get_result(c).await?;
    let id = match go {
        A => insert_into(t::table).values(x).returning(t::id).get_results::<i64>(c).await?,
        B => t::table.select(t::id).get_result::<i64>(c).await?,
    };
}
"#;
    let sites = plant(src);
    assert_eq!(sites.len(), 2);
    assert!(sites.iter().all(|s| !s.write), "{sites:?}");
}

#[test]
fn the_function_of_a_site_is_the_nearest_fn() {
    let src = "fn a() {}\nasync fn b(c: &mut C) {\n    insert_into(t).returning(i).get_result::<i64>(c).await?;\n}\nfn c() {}\n";
    let sites = plant(src);
    assert_eq!(sites.len(), 1);
    assert_eq!(sites[0].function, "b");
}

#[test]
fn the_mcp_audit_row_is_not_read_by_get_result_any_more() {
    // the named case of the S-RAW-12 QA (F-1): the write-ahead audit row of an MCP call
    let text = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/mcp_store.rs"))
        .expect("mcp_store.rs");
    let code = blank(&text);
    let at = code
        .find("async fn insert_call_row")
        .expect("insert_call_row");
    let body_end = code[at..]
        .find("\nasync fn ")
        .map_or(code.len(), |n| at + n);
    let body = &code[at..body_end];
    assert!(
        !has_word(body, "get_result", None),
        "insert_call_row reads an autocommit INSERT .. RETURNING with get_result"
    );
    assert!(
        has_word(body, "get_results", None),
        "insert_call_row reads the whole stream"
    );
}

// ---- S-RAW-12b QA: the guard attacked (the evasion table, as tests) ----
//
// Three tables. `FLAGGED`: shapes of an autocommit `get_result` on a write that the scan MUST name. `PASSING`: shapes that must NOT be named
// (a read, the whole stream, the transaction forms). `BLIND`: shapes of a real trap (or of a real transaction) that the scan does NOT see
// today: they are RECORDED here as what the scan does, not as what it should do; a stronger scan turns an entry of `BLIND` red, and the
// entry then moves to `FLAGGED` (that is the point: the blind spots are a list, not a surprise).

/// The problems the whole guard (the exposed sites with the pinned allow-list and its call check) finds in `texts`.
fn full_problems(texts: &[(String, String)]) -> Vec<String> {
    let sites = crate_sites(texts);
    let exposed: Vec<&Site> = sites
        .iter()
        .filter(|s| s.write && !s.in_transaction)
        .collect();
    let mut problems = helper_problems(texts);
    for site in &exposed {
        if !ALLOWED
            .iter()
            .any(|(file, function, _, _)| *file == site.file && *function == site.function)
        {
            problems.push(format!(
                "{}:{} (fn {})",
                site.file, site.line, site.function
            ));
        }
    }
    for (file, function, count, _) in ALLOWED {
        let n = exposed
            .iter()
            .filter(|s| s.file == *file && s.function == *function)
            .count();
        if n != *count {
            problems.push(format!(
                "ALLOWED ({file}, {function}) matches {n}, pinned {count}"
            ));
        }
    }
    problems
}

const FLAGGED: &[(&str, &str)] = &[
    (
        "insert returning",
        "async fn f(c: &mut C) { let id = diesel::insert_into(t::table).values(&r).returning(t::id).get_result::<Uuid>(c).await?; }",
    ),
    (
        "update returning",
        "async fn f(c: &mut C) { let a = diesel::update(t::table.find(1)).set(t::a.eq(2)).returning(t::a).get_result::<i32>(c).await?; }",
    ),
    (
        "delete returning optional",
        "async fn f(c: &mut C) { let a = diesel::delete(t::table.find(1)).returning(t::a).get_result::<i32>(c).await.optional()?; }",
    ),
    (
        "upsert returning",
        "async fn f(c: &mut C) { insert_into(t::table).values(x).on_conflict(t::id).do_update().set(t::n.eq(t::n + 1)).returning(t::n).get_result::<i64>(c).await?; }",
    ),
    (
        "insert, the whole row (no returning)",
        "async fn f(c: &mut C) { let row = diesel::insert_into(t::table).values(&r).get_result::<Row>(c).await?; }",
    ),
    (
        "the base bound to a let, the returning in the chain",
        "async fn f(c: &mut C) { let upsert = insert_into(t::table).values(x).on_conflict(t::id).do_update().set(a);\n let n = FilterDsl::filter(upsert, t::n.lt(3)).returning(t::n).get_result::<i64>(c).await?; }",
    ),
    (
        "the whole statement in a macro body",
        "macro_rules! take { ($c:expr) => { diesel::insert_into(t::table).values(x).returning(t::id).get_result::<i64>($c).await } }",
    ),
    (
        "a macro that builds the write",
        "macro_rules! w { () => { update(t::table).set(a) } }\nasync fn f(c: &mut C) { w!().returning(t::a).get_result::<i64>(c).await?; }",
    ),
    (
        "build_transaction configured, never run",
        "async fn f(conn: &mut C) { let b = conn.build_transaction().read_only();\n update(t::table).set(a).returning(i).get_result::<i64>(conn).await?; }",
    ),
    (
        "a transaction AFTER the write",
        "async fn f(conn: &mut C) { insert_into(t::table).values(x).returning(i).get_result::<i64>(conn).await?;\n conn.transaction::<_, E, _>(async |tx| { Ok(()) }).await?; }",
    ),
    (
        "a transaction BEFORE the write (closed)",
        "async fn f(conn: &mut C) { conn.transaction::<_, E, _>(async |tx| { Ok(()) }).await?;\n update(t::table).set(a).returning(i).get_result::<i64>(conn).await?; }",
    ),
    (
        "a spawned task",
        "async fn f(c: C) { tokio::spawn(async move { update(t::table).set(a).returning(i).get_result::<i64>(&mut c).await }); }",
    ),
    (
        "a match arm",
        "async fn f(c: &mut C) { let r = match k { A => insert_into(t::table).values(x).returning(i).get_result::<i64>(c).await?, B => 0 }; }",
    ),
    (
        "an if let",
        "async fn f(c: &mut C) { if let Some(x) = update(t::table).set(a).returning(i).get_result::<i64>(c).await.optional()? { go(x); } }",
    ),
    (
        "an async block bound to a let",
        "async fn f(c: &mut C) { let fut = async { update(t::table).set(a).returning(i).get_result::<i64>(c).await }; fut.await; }",
    ),
    (
        "a line break before the turbofish",
        "async fn f(c: &mut C) { update(t::table)\n    .set(a)\n    .returning(i)\n    .get_result\n    ::<i64>(c).await?; }",
    ),
    (
        "`transaction(` only in a comment and a string",
        "async fn f(c: &mut C) {\n // conn.transaction(async |tx| {\n let s = \"conn.transaction(\";\n update(t::table).set(a).returning(i).get_result::<i64>(c).await?; }",
    ),
    (
        "inside #[cfg(test)] (informational)",
        "#[cfg(test)]\nmod tests { async fn t(c: &mut C) { insert_into(t::table).values(x).returning(i).get_result::<i64>(c).await.unwrap(); } }",
    ),
    (
        "the trait imported under another name (a method call is unaffected)",
        "use diesel_async::RunQueryDsl as R;\nasync fn f(c: &mut C) { update(t::table).set(a).returning(i).get_result::<i64>(c).await?; }",
    ),
    (
        "a write in a closure passed to a method called `run`",
        "async fn f(c: &mut C) { x.run(|c2| async { insert_into(t::table).values(v).returning(i).get_result::<i64>(c2).await }).await; }",
    ),
];

const PASSING: &[(&str, &str)] = &[
    (
        "a select",
        "async fn f(c: &mut C) { let n = t::table.select(t::n).get_result::<i64>(c).await?; }",
    ),
    (
        "a select by function",
        "async fn f(c: &mut C) { let at = diesel::select(now()).get_result::<Ts>(c).await?; }",
    ),
    (
        "the whole stream of a write",
        "async fn f(c: &mut C) { let ids = insert_into(t::table).values(x).returning(i).get_results::<i64>(c).await?; }",
    ),
    (
        "execute on a write",
        "async fn f(c: &mut C) { let n = update(t::table).set(a).execute(c).await?; }",
    ),
    (
        "load, then the first",
        "async fn f(c: &mut C) { let r = update(t::table).set(a).returning(i).load::<i64>(c).await?.into_iter().next(); }",
    ),
    (
        "a write in a transaction",
        "async fn f(c: &mut C) { c.transaction::<_, E, _>(async |tx| { insert_into(t::table).values(x).returning(i).get_result::<i64>(tx).await }).await?; }",
    ),
    (
        "a write in a nested closure of a transaction",
        "async fn f(c: &mut C) { c.transaction::<_, E, _>(async |tx| { for _ in 0..2 { let g = || { update(t::table).set(a).returning(i).get_result::<i64>(tx) }; } Ok(()) }).await?; }",
    ),
    (
        "a write in build_transaction().run",
        "async fn f(c: &mut C) { c.build_transaction().serializable().run(|tx| async move { update(t::table).set(a).returning(i).get_result::<i64>(tx).await }.scope_boxed()).await?; }",
    ),
    (
        "a first on a select",
        "async fn f(c: &mut C) { let r = t::table.filter(t::a.eq(1)).first::<Row>(c).await.optional()?; }",
    ),
    (
        "the words in a comment and a string",
        "async fn f() { // update(t).returning(i).get_result(c)\n let s = \"insert_into(t).get_result(c)\"; }",
    ),
    (
        "an unrelated method named get_result",
        "async fn f(job: Job) { let r = job.output().get_result(); }",
    ),
    (
        "an unrelated function whose name holds the word",
        "async fn f(c: &mut C) { let r = my_get_result(update_all(t)).await; }",
    ),
];

/// What the scan does NOT see (a real trap, or a real transaction it takes for none). Each entry is a recorded blind spot.
const BLIND: &[(&str, &str)] = &[
    (
        "a write builder bound to a let, read on a later line (the stated limit)",
        "async fn f(c: &mut C) { let q = diesel::insert_into(t::table).values(&r).returning(t::id);\n let id = q.get_result::<i64>(c).await?; }",
    ),
    (
        "the returning moved into the let that already holds the write (the shape of take_day_slot's own text)",
        "async fn f(c: &mut C) { let upsert = insert_into(daily::table).values(x).on_conflict(daily::day).do_update().set(a).returning(daily::sent);\n let n = FilterDsl::filter(upsert, daily::sent.lt(3)).get_result::<i64>(c).await?; }",
    ),
    (
        "a helper function that returns the builder",
        "fn q() -> impl LoadQuery { update(t::table).set(a).returning(i) }\nasync fn f(c: &mut C) { let r = q().get_result::<i64>(c).await?; }",
    ),
    (
        "the trait method called by path (no leading dot)",
        "async fn f(c: &mut C) { let r = RunQueryDsl::get_result::<i64>(update(t::table).set(a).returning(i), c).await?; }",
    ),
    (
        "the builder constructor imported under another name",
        "use diesel::insert_into as ins;\nasync fn f(c: &mut C) { let r = ins(t::table).values(x).get_result::<Row>(c).await?; }",
    ),
    (
        "a macro that takes the builder as an argument",
        "macro_rules! one { ($q:expr, $c:expr) => { $q.get_result::<i64>($c).await } }\nasync fn f(c: &mut C) { let r = one!(update(t::table).set(a).returning(i), c)?; }",
    ),
    (
        "save_changes (diesel-async's `get_result` inside)",
        "async fn f(c: &mut C) { let r = row.save_changes::<Row>(c).await?; }",
    ),
    (
        "a raw statement (the raw-SQL gates are the guard of that)",
        "async fn f(c: &mut C) { let r = sql_query(\"UPDATE t SET a = 1 RETURNING a\").get_result::<R>(c).await?; }",
    ),
    (
        "an autocommit write on ANOTHER connection inside a transaction closure",
        "async fn f(conn: &mut C) { conn.transaction::<_, E, _>(async |tx| { let mut other = pool.get().await?; update(t::table).set(a).returning(i).get_result::<i64>(&mut other).await }).await?; }",
    ),
    (
        "a free function that is called `transaction` and is none",
        "async fn f(c: &mut C) { transaction(async |c2| { update(t::table).set(a).returning(i).get_result::<i64>(c2).await }).await?; }",
    ),
    (
        "a method called `transaction` of something that is no connection",
        "async fn f(l: &mut Log, c: &mut C) { l.transaction(|c2| { update(t::table).set(a).returning(i).get_result::<i64>(c2) }); }",
    ),
];

// ---- the proposed stronger rule, measured (a function-level taint) ----
//
// A `get_result` (method or path) outside a transaction closure, in a function whose text mentions ANY write word (`insert_into(`,
// `update(`, `delete(`, `returning(`, `on_conflict(`, `values(`, `save_changes`, `sql_query(`), is named, whatever the builder looks
// like at the call: a builder bound to a `let`, returned by a helper, passed to a macro, an alias of the constructor, `save_changes`, a
// raw statement. The price is the false positive of a function that holds a write read by `execute` AND an autocommit read by
// `get_result`; the test below counts them on this tree.

const WRITE_WORDS: &[(&str, Option<u8>)] = &[
    ("insert_into", Some(b'(')),
    ("update", Some(b'(')),
    ("delete", Some(b'(')),
    ("returning", Some(b'(')),
    ("on_conflict", Some(b'(')),
    ("values", Some(b'(')),
    ("save_changes", None),
    ("sql_query", Some(b'(')),
];

fn fn_span(code: &str, at: usize) -> (usize, usize) {
    let b = code.as_bytes();
    let mut start = 0;
    let mut from = 0;
    while let Some(found) = code[from..at].find("fn ") {
        let s = from + found;
        from = s + 3;
        if s > 0 && is_word_byte(b[s - 1]) {
            continue;
        }
        start = s;
    }
    let mut end = code.len();
    let mut from = at;
    while let Some(found) = code[from..].find("fn ") {
        let s = from + found;
        from = s + 3;
        if s > 0 && is_word_byte(b[s - 1]) {
            continue;
        }
        end = s;
        break;
    }
    (start, end)
}

/// (line, function) of every site the stronger rule names in `src`.
fn strong_sites(src: &str) -> Vec<(usize, String)> {
    let code = blank(src);
    let b = code.as_bytes();
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(found) = code[from..].find("get_result") {
        let start = from + found;
        let end = start + "get_result".len();
        from = end;
        if (start > 0 && is_word_byte(b[start - 1])) || (end < b.len() && is_word_byte(b[end])) {
            continue;
        }
        // a method call (`.get_result`) or a path (`X::get_result`), never the definition `fn get_result`
        let mut k = start;
        while k > 0 && b[k - 1].is_ascii_whitespace() {
            k -= 1;
        }
        let method = k > 0 && b[k - 1] == b'.';
        let path = k >= 2 && &b[k - 2..k] == b"::";
        if !(method || path) {
            continue;
        }
        let inside = if method {
            in_transaction(&code, k - 1)
        } else {
            in_transaction(&code, k - 2)
        };
        if inside {
            continue;
        }
        let (s, e) = fn_span(&code, start);
        let body = &code[s..e];
        if WRITE_WORDS.iter().any(|(w, next)| has_word(body, w, *next)) {
            out.push((
                code[..start].bytes().filter(|&c| c == b'\n').count() + 1,
                enclosing_fn(&code, start),
            ));
        }
    }
    out
}

#[test]
fn qa_the_stronger_rule_sees_what_the_scan_is_blind_to() {
    let missed_by_strong: Vec<&str> = BLIND
        .iter()
        .filter(|(_, src)| strong_sites(src).is_empty())
        .map(|(name, _)| *name)
        .collect();
    // what the function-level rule still cannot see: a builder built in ANOTHER function (a helper that returns it, a macro that takes
    // it), a write on a second connection inside a transaction closure, and a function that is called `transaction` and is none (those
    // are about what a transaction IS, not about the builder)
    eprintln!("blind to the stronger rule too: {missed_by_strong:?}");
    assert_eq!(
        missed_by_strong,
        vec![
            "a helper function that returns the builder",
            "a macro that takes the builder as an argument",
            "save_changes (diesel-async's `get_result` inside)",
            "an autocommit write on ANOTHER connection inside a transaction closure",
            "a free function that is called `transaction` and is none",
            "a method called `transaction` of something that is no connection",
        ]
    );
    // and it keeps every shape of the PASSING table quiet (the table has no function that reads with `get_result` beside a write)
    let loud: Vec<&str> = PASSING
        .iter()
        .filter(|(_, src)| !strong_sites(src).is_empty())
        .map(|(name, _)| *name)
        .collect();
    assert!(loud.is_empty(), "{loud:?}");
}

#[test]
fn qa_the_stronger_rule_on_this_tree_costs_this_many_false_positives() {
    let mut named: Vec<String> = Vec::new();
    let mut by_name: Vec<String> = Vec::new();
    for (file, text) in crate_texts() {
        for (line, function) in strong_sites(&text) {
            let allowed = ALLOWED
                .iter()
                .any(|(f, n, _, _)| *f == file && *n == function);
            if !allowed {
                named.push(format!("{file}:{line} fn {function}"));
                by_name.push(format!("{file} fn {function}"));
            }
        }
    }
    eprintln!(
        "the stronger rule names {} site(s) the scan does not: {named:#?}",
        named.len()
    );
    // the count is the finding. It was zero on the S-RAW-12b tree (the stronger rule a free tightening of the guard). The integration of
    // S-RAW-7b (batch 18) adds exactly TWO named sites, both READS: a `SELECT` read with `get_result` (a read has no COMMIT to hide, so it is
    // not the defect this file guards) inside a function that also holds a write or a savepoint, which the function-level rule cannot tell
    // apart. They are pinned by (file, function), one site each: a THIRD site, a second `get_result` in either function, or a new function
    // fails here, and either of the two turning into a write is named by the real scan above (no allow-list entry is made for them).
    by_name.sort();
    assert_eq!(
        by_name,
        vec![
            // `diesel::select(clock!().lt(at)).get_result(conn)`: the "is this token still good" read before the insert of the restore
            "agent_runtime.rs fn restore".to_string(),
            // `diesel::select(to_regclass(..).is_not_null()).get_result::<bool>(tx)`: the probe before the savepoint of the legacy cleanup
            "server_registry.rs fn clear_legacy_rows".to_string(),
        ],
        "{named:#?}"
    );
}

#[test]
fn qa_attack_every_shape_that_must_be_flagged_is_flagged() {
    let missed: Vec<&str> = FLAGGED
        .iter()
        .filter(|(_, src)| exposed(src) == 0)
        .map(|(name, _)| *name)
        .collect();
    assert!(
        missed.is_empty(),
        "the scan does not name these ({} of {}): {missed:?}",
        missed.len(),
        FLAGGED.len()
    );
    assert!(FLAGGED.len() >= 15);
}

#[test]
fn qa_attack_every_shape_that_must_pass_passes() {
    let named: Vec<&str> = PASSING
        .iter()
        .filter(|(_, src)| exposed(src) != 0)
        .map(|(name, _)| *name)
        .collect();
    assert!(named.is_empty(), "the scan wrongly names: {named:?}");
    assert!(PASSING.len() >= 8);
}

#[test]
fn qa_the_blind_spots_are_a_recorded_list() {
    let seen: Vec<&str> = BLIND
        .iter()
        .filter(|(_, src)| exposed(src) != 0)
        .map(|(name, _)| *name)
        .collect();
    assert!(
        seen.is_empty(),
        "the scan now sees these: move each to FLAGGED: {seen:?}"
    );
}

#[test]
fn qa_a_transaction_wrapper_of_another_name_is_a_false_positive() {
    // a real transaction behind a helper of the crate (`run_in_tx`): the scan names it (the cost of a name-based rule)
    let src = "async fn f(c: &mut C) { run_in_tx(c, async |tx| { update(t::table).set(a).returning(i).get_result::<i64>(tx).await }).await?; }";
    assert_eq!(exposed(src), 1);
}

#[test]
fn qa_an_allowed_helper_called_from_another_file_is_not_checked() {
    // `bump_policy` made visible to another module and called from there outside a transaction: `helper_problems` reads the calls of the
    // helper's OWN file only
    let mut texts = crate_texts();
    assert!(full_problems(&texts).is_empty(), "the tree is clean");
    let planted = "async fn qa_plant(conn: &mut Conn) { bump_policy(conn, id, 1, now).await; }\n";
    let channels = texts
        .iter_mut()
        .find(|(f, _)| f == "channels.rs")
        .expect("channels.rs");
    channels.1.push_str(planted);
    assert!(
        full_problems(&texts).is_empty(),
        "the scan now follows the helper into other files: move this to the flagged shapes"
    );
}

#[test]
fn qa_a_second_function_with_an_allowed_name_is_caught_by_the_pinned_count() {
    let mut texts = crate_texts();
    let policy = texts
        .iter_mut()
        .find(|(f, _)| f == "policy.rs")
        .expect("policy.rs");
    policy.1.push_str(
        "\nimpl Other { async fn bump_policy(conn: &mut Conn) { update(t::table).set(a).returning(i).get_result::<i64>(conn).await; } }\n",
    );
    let problems = full_problems(&texts);
    assert!(
        problems
            .iter()
            .any(|p| p.contains("ALLOWED (policy.rs, bump_policy)")),
        "{problems:?}"
    );
}

#[test]
fn qa_a_new_autocommit_write_in_a_new_file_is_caught() {
    let mut texts = crate_texts();
    texts.push((
        "brand_new.rs".to_string(),
        "async fn fresh(c: &mut Conn) { update(t::table).set(a).returning(i).get_result::<i64>(c).await; }"
            .to_string(),
    ));
    let problems = full_problems(&texts);
    assert!(
        problems.iter().any(|p| p.starts_with("brand_new.rs:1")),
        "{problems:?}"
    );
}
