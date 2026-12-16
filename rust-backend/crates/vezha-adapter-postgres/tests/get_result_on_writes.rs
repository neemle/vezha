//! VEZHA-29 S-RAW-12b / S-RAW-12c / S-RAW-12d: a permanent source scan, the BACKSTOP of the compiler guard. A reader that takes one row of an
//! answer and drops the rest (`get_result`, `load_stream`, `load_iter`, `save_changes`, `update_and_fetch`, `internal_load`) on a statement
//! that is, or may be, a WRITE outside an explicit transaction is refused.
//!
//! Why. diesel-async's `get_result` is `LoadNext`: it takes the FIRST row of the answer and DROPS the stream. What the server sends after
//! the rows of a `RETURNING` statement is read by nobody, and for an AUTOCOMMIT statement that includes the COMMIT: a deferred constraint
//! trigger that raises at COMMIT leaves `get_result` answering `Ok(row)` for a write the server rolled back (S-RAW-12 QA, finding F-1: the
//! write-ahead audit row of an MCP call, `McpStore::insert_audit_row`, answered an id for a row that was never stored, so the call ran with
//! no audit row). A write inside an explicit transaction is immune (its COMMIT is a statement of its own whose error the caller reads);
//! an autocommit write must read the WHOLE stream: `execute` (and its row count), `get_results`, or the crate's one reader
//! `call::FirstRow::first_row` (the whole answer, its first row, `NotFound` for none).
//!
//! The two layers (S-RAW-12c). The PRIMARY guard is the compiler's: every one of those readers is a `disallowed-method` of
//! `ci/sql-lint/clippy.toml`, resolved by the type system whatever the shape of the call (`scripts/ci/check-sql-lint.sh`, pinned at ZERO
//! sites in `ci/baselines/sql-lint.txt`: a new call is a new line, which the PR guard refuses without the owner's label). THIS file is the
//! plain-tier backstop that runs in every `cargo test` and refuses what the pin could be made to allow: it sees the text, so it does not need
//! the six-configuration clippy run, and a line of the pin that an owner label let in for a READ still fails here when the function is a write.
//!
//! What it scans: every `.rs` file under `src/` of EVERY crate of the workspace, comments and string literals blanked. A site is a call of
//! one of the [`READERS`] (a method `.get_result(..)` or a path `RunQueryDsl::get_result(..)`; `get_results` is a different, safe method).
//! It is EXPOSED when it is NOT inside a transaction closure (an enclosing call `.transaction(..)`, the adapter's one form
//! `conn.transaction::<_, E, _>(async |tx| { .. })`, or `.build_transaction()..run(..)`) and either
//! * its builder chain (from the start of the expression to the call) names `insert_into(`, `update(`, `delete(`, `.returning(` or
//!   `.on_conflict(`, or invokes a crate macro whose body does (the chain rule of S-RAW-12b), or
//! * **the function that holds it mentions any write word** (S-RAW-12c, the function-level rule that the S-RAW-12b QA, finding QF-1,
//!   measured at zero false positives): a builder bound to a `let` and read on a later line (the style of `take_day_slot`), an alias of the
//!   constructor, a path call, `save_changes` all end here. S-RAW-12d (QF-2 of the S-RAW-12c QA): the function is the ITEM, its text taken
//!   by BRACE MATCHING from its `fn` to the `}` of its body (the outermost function item that holds the call, nested `fn` items inside it
//!   included), not "up to the next `fn `": a nested `fn` between the write and the reader no longer cuts the function in two. A function is
//!   also a write function for the reader in it when its SIGNATURE takes or returns a query builder (`impl LoadQuery`, `Q: RunQueryDsl`,
//!   `QueryFragment`, `InsertStatement` ..: a wrapper or generic function whose builder is the caller's), when its text calls a crate
//!   function whose return type is a builder (a helper that returns the statement), and a reader that stands OUTSIDE every function body
//!   (the body of a `macro_rules!`, whose builder is the caller's) is exposed whatever the macro holds.
//!
//! **Limits, written down (the compiler guard has none of them):** a builder held in a struct field or a box and read through `self`
//! (the signature names no builder type), the connection's own `load` (its name is the safe reader's, so it is not text-checkable), a
//! macro of ANOTHER crate that expands to a reader (the scan sees the reader in the macro's own crate, where the macro body is judged, and
//! a function-like proc macro that builds the call from a string is invisible), a write on a second connection inside a transaction closure
//! and a function that is called `transaction` and is none are not seen: the [`BLIND`] table records them. The shapes that both layers
//! are held against are the corpus `ci/sql-lint/corpus-adapter.rs.in` with its table `ci/sql-lint/corpus.txt` (the compiler layer reads
//! the same files in `scripts/ci/check-sql-lint.sh`). No wall-clock threshold; plain tier (no database).

use std::fs;
use std::path::{Path, PathBuf};

/// The readers that leave the rest of an answer unread (the same class as the S-RAW-12c entries of `ci/sql-lint/clippy.toml`).
const READERS: &[&str] = &[
    "get_result",
    "load_stream",
    "load_iter",
    "save_changes",
    "update_and_fetch",
    // S-RAW-12d (QF-1 of the S-RAW-12c QA): the one method that all of the above call
    "internal_load",
];

// There is NO allow-list (S-RAW-12c). S-RAW-12b had one for three helpers (`insert_token`, `bump_policy`, `bump_version`) that take a
// transaction's connection and read their write with `get_result`, each with its callers checked. They read with `first_row` now, in a
// transaction or not, so no site needs the judgement "is the caller a transaction": a site that this scan names is converted, never excused.

/// One call of a [`READERS`] method.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Site {
    file: String,
    line: usize,
    function: String,
    /// which of the [`READERS`] it is
    reader: &'static str,
    /// the builder chain of the call names a write (the chain rule of S-RAW-12b)
    write: bool,
    /// the function that holds the call names a write word or a write macro (the function-level rule of S-RAW-12c)
    tainted: bool,
    in_transaction: bool,
}

impl Site {
    /// Named by the guard: outside a transaction closure of its own text, and a write by its chain or by its function.
    fn exposed(&self) -> bool {
        !self.in_transaction && (self.write || self.tainted)
    }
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

/// What the sources define that makes a call a write: the `macro_rules!` whose body is a write builder, and the functions whose RETURN type
/// is a query builder (S-RAW-12d: a helper that returns the statement, read at its caller).
#[derive(Debug, Default, Clone)]
struct Defs {
    macros: Vec<String>,
    builders: Vec<String>,
}

impl Defs {
    /// The definitions of one text (blanked).
    fn of(code: &str) -> Defs {
        let builders = fn_items(code)
            .iter()
            .filter(|f| returns_a_builder(&code[f.start..f.open]))
            .map(|f| f.name.clone())
            .collect();
        Defs {
            macros: write_macros(code),
            builders,
        }
    }

    /// The definitions of many texts, each blanked here.
    fn of_all(texts: &[(String, String)]) -> Defs {
        let mut all = Defs::default();
        for (_, text) in texts {
            let one = Defs::of(&blank(text));
            all.macros.extend(one.macros);
            all.builders.extend(one.builders);
        }
        all.macros.sort();
        all.macros.dedup();
        all.builders.sort();
        all.builders.dedup();
        all
    }
}

/// The type names that make a signature "a query builder is passed or returned here" (the types of diesel's statements and the traits that
/// the readers are called through).
const BUILDER_TYPES: &[&str] = &[
    "LoadQuery",
    "RunQueryDsl",
    "QueryFragment",
    "AsQuery",
    "InsertStatement",
    "UpdateStatement",
    "DeleteStatement",
    "IncompleteInsertStatement",
];

/// Whether a signature (`fn name .. ->  ret`) names a builder type anywhere (a parameter that takes one, a bound, or the return type).
fn signature_names_a_builder(signature: &str) -> bool {
    BUILDER_TYPES.iter().any(|ty| has_word(signature, ty, None))
}

/// Whether a signature RETURNS a builder: a builder type after its `->` and before its `where` clause (a bound on `Self` is not the return type:
/// `FirstRow::first_row` returns a future and has `where Self: LoadQuery`).
fn returns_a_builder(signature: &str) -> bool {
    signature.split_once("->").is_some_and(|(_, ret)| {
        let b = ret.as_bytes();
        let end = ret
            .match_indices("where")
            .find(|(i, w)| {
                (*i == 0 || !is_word_byte(b[i - 1]))
                    && b.get(i + w.len()).is_none_or(|c| !is_word_byte(*c))
            })
            .map_or(ret.len(), |(i, _)| i);
        signature_names_a_builder(&ret[..end])
    })
}

/// Whether a builder chain is a write statement (`defs` hold the crate's macros whose body is one and its functions that return one).
fn is_write(chain: &str, defs: &Defs) -> bool {
    has_word(chain, "insert_into", Some(b'('))
        || has_word(chain, "update", Some(b'('))
        || has_word(chain, "delete", Some(b'('))
        || has_word(chain, "returning", Some(b'('))
        || has_word(chain, "on_conflict", Some(b'('))
        || defs
            .macros
            .iter()
            .any(|name| has_word(chain, name, Some(b'!')))
        || defs
            .builders
            .iter()
            .any(|name| has_word(chain, name, Some(b'(')))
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
        if is_write(&code[k..end], &Defs::default()) && !name.is_empty() {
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

/// The words that make a function a WRITE function for the function-level rule (a text `has_word` match, followed by `(` where given).
const WRITE_WORDS: &[(&str, Option<u8>)] = &[
    ("insert_into", Some(b'(')),
    ("update", Some(b'(')),
    ("delete", Some(b'(')),
    ("returning", Some(b'(')),
    ("on_conflict", Some(b'(')),
    ("values", Some(b'(')),
    ("save_changes", None),
    ("update_and_fetch", None),
    ("sql_query", Some(b'(')),
];

/// One function item of a blanked text: from its `fn` keyword, through its signature, to the `{` that opens its body and the `}` that closes it.
#[derive(Debug, Clone)]
struct FnItem {
    name: String,
    /// the `fn` keyword
    start: usize,
    /// the `{` of the body (the signature is `start..open`)
    open: usize,
    /// the matching `}`
    close: usize,
}

/// The index of the `}` that matches the `{` at `open` (the text is blanked, so strings and comments hold no brace); the last byte of the
/// text when it never closes.
fn matching_brace(b: &[u8], open: usize) -> usize {
    let mut depth = 0usize;
    for (n, &c) in b[open..].iter().enumerate() {
        match c {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return open + n;
                }
            }
            _ => {}
        }
    }
    b.len().saturating_sub(1)
}

/// Every function item that has a body, nested ones included (S-RAW-12d, QF-2: the span of a function is found by brace matching, so a
/// nested `fn` item in the middle of a function does not end it). A declaration without a body (a trait method) ends at its `;` and is skipped.
fn fn_items(code: &str) -> Vec<FnItem> {
    let b = code.as_bytes();
    let mut items = Vec::new();
    let mut from = 0;
    while let Some(found) = code[from..].find("fn ") {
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
        if k == name_start {
            continue; // `fn(` of a function pointer type
        }
        // the body: the first `{` at bracket depth 0 that comes before a `;` at depth 0 (`[u8; 4]` and `(A, B)` hold semicolons and commas)
        let mut depth = 0usize;
        let mut open = None;
        let mut j = k;
        while j < b.len() {
            match b[j] {
                b'(' | b'[' => depth += 1,
                b')' | b']' => depth = depth.saturating_sub(1),
                b'{' if depth == 0 => {
                    open = Some(j);
                    break;
                }
                b';' if depth == 0 => break,
                _ => {}
            }
            j += 1;
        }
        if let Some(open) = open {
            items.push(FnItem {
                name: code[name_start..k].to_string(),
                start,
                open,
                close: matching_brace(b, open),
            });
        }
    }
    items
}

/// The (outermost, innermost) function items whose body holds `at`: the outermost gives the TEXT that the function-level rule judges, the
/// innermost gives the NAME that the report shows.
fn enclosing(items: &[FnItem], at: usize) -> (Option<&FnItem>, Option<&FnItem>) {
    let holding: Vec<&FnItem> = items
        .iter()
        .filter(|f| f.open < at && at < f.close)
        .collect();
    (
        holding.iter().min_by_key(|f| f.start).copied(),
        holding.iter().max_by_key(|f| f.start).copied(),
    )
}

/// Every call of a [`READERS`] method in `src` (a method `.reader(..)` or a path `X::reader(..)`; never the definition `fn reader`).
fn scan(file: &str, src: &str, defs: &Defs) -> Vec<Site> {
    let code = blank(src);
    let b = code.as_bytes();
    let items = fn_items(&code);
    let mut sites = Vec::new();
    for &reader in READERS {
        let mut from = 0;
        while let Some(found) = code[from..].find(reader) {
            let start = from + found;
            let end = start + reader.len();
            from = end;
            // the whole word (not `get_results`, not `my_get_result`)
            if (start > 0 && is_word_byte(b[start - 1])) || (end < b.len() && is_word_byte(b[end]))
            {
                continue;
            }
            let mut k = start;
            while k > 0 && b[k - 1].is_ascii_whitespace() {
                k -= 1;
            }
            let method = k > 0 && b[k - 1] == b'.';
            let path = k >= 2 && &b[k - 2..k] == b"::";
            if !(method || path) {
                continue;
            }
            let anchor = if method { k - 1 } else { k - 2 };
            let write = method && is_write(&code[chain_start(&code, anchor)..anchor], defs);
            let (outer, inner) = enclosing(&items, start);
            let tainted = match outer {
                // the function-level rule: the ITEM's text (nested items included), its signature included
                Some(f) => {
                    let text = &code[f.start..=f.close.min(code.len() - 1)];
                    signature_names_a_builder(&code[f.start..f.open])
                        || WRITE_WORDS
                            .iter()
                            .any(|(word, next)| has_word(text, word, *next))
                        || defs
                            .macros
                            .iter()
                            .any(|name| has_word(text, name, Some(b'!')))
                        || defs
                            .builders
                            .iter()
                            .any(|name| has_word(text, name, Some(b'(')))
                }
                // a reader outside every function body (a `macro_rules!` body, an item initialiser): its builder is somebody else's
                None => true,
            };
            sites.push(Site {
                file: file.to_string(),
                line: code[..start].bytes().filter(|&c| c == b'\n').count() + 1,
                function: inner.map_or_else(|| String::from("<none>"), |f| f.name.clone()),
                reader,
                write,
                tainted,
                in_transaction: in_transaction(&code, anchor),
            });
        }
    }
    sites.sort_by_key(|s| s.line);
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

/// The (`<crate>/<file under src/>`, text) of every `.rs` file under `src/` of EVERY crate of the workspace (S-RAW-12c, QF-6 of the S-RAW-12b
/// QA: a second crate that adds diesel-async was outside the scan), or, with `dir = "tests"`, of the integration tests of THIS crate (the
/// scan's eyes: they are full of `get_result` calls, so a scan that finds none has lost them).
fn texts_of(dir: &str) -> Vec<(String, String)> {
    let this = Path::new(env!("CARGO_MANIFEST_DIR"));
    let crates = if dir == "src" {
        let mut dirs: Vec<PathBuf> = fs::read_dir(this.parent().expect("the crates directory"))
            .expect("the crates directory")
            .map(|e| e.expect("a directory entry").path())
            .filter(|p| p.join("src").is_dir())
            .collect();
        dirs.sort();
        dirs
    } else {
        vec![this.to_path_buf()]
    };
    let mut texts = Vec::new();
    for krate in crates {
        let root = krate.join(dir);
        let mut files = Vec::new();
        rust_files(&root, &mut files);
        let label = krate
            .file_name()
            .expect("a crate directory")
            .to_string_lossy()
            .into_owned();
        for p in files {
            let name = p
                .strip_prefix(&root)
                .expect("under the directory")
                .to_string_lossy()
                .replace('\\', "/");
            let text = fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
            texts.push((format!("{label}/{name}"), text));
        }
    }
    texts
}

/// The crates of the workspace that have a `src/`, by their directory under `crates/`: listed here, independently of [`texts_of`], so that a scan
/// that silently reads fewer crates is a failure (QF-3 of the S-RAW-12c QA: the scope of the scan was restricted by a mutant and every test stayed green).
fn crates_with_sources() -> Vec<String> {
    let crates_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the crates directory")
        .to_path_buf();
    let mut labels: Vec<String> = fs::read_dir(&crates_dir)
        .expect("the crates directory")
        .map(|e| e.expect("a directory entry").path())
        .filter(|p| p.join("src").is_dir())
        .map(|p| {
            p.file_name()
                .expect("a crate directory")
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    labels.sort();
    labels
}

/// The sources of every crate of the workspace (what the guard judges).
fn crate_texts() -> Vec<(String, String)> {
    let texts = texts_of("src");
    assert!(
        texts.len() > 500,
        "the scan found only {} files under src/ of the crates",
        texts.len()
    );
    assert!(
        texts
            .iter()
            .any(|(f, _)| f == "vezha-adapter-postgres/mcp_store.rs"),
        "the adapter is in the scan"
    );
    // every crate that has a `src/` has at least one file in the scan (S-RAW-12d, QF-3: M12 narrowed `texts_of("src")` to two crates)
    let labels = crates_with_sources();
    assert!(
        labels.len() >= 10,
        "the workspace has {} crates with a src/: the listing lost them",
        labels.len()
    );
    let missing = crates_missing_from_the_scan(&labels, &texts);
    assert!(
        missing.is_empty(),
        "these crates have a src/ and no file in the scan: {missing:?}"
    );
    texts
}

/// The crates of `labels` that have no file in `texts` (a scan that reads fewer crates than the workspace has).
fn crates_missing_from_the_scan(labels: &[String], texts: &[(String, String)]) -> Vec<String> {
    labels
        .iter()
        .filter(|label| {
            let prefix = format!("{label}/");
            !texts.iter().any(|(f, _)| f.starts_with(&prefix))
        })
        .cloned()
        .collect()
}

#[test]
fn a_crate_with_no_file_in_the_scan_is_reported() {
    let labels = vec!["a".to_string(), "b".to_string()];
    let only_a = vec![("a/lib.rs".to_string(), String::new())];
    assert_eq!(crates_missing_from_the_scan(&labels, &only_a), vec!["b"]);
    let both = vec![
        ("a/lib.rs".to_string(), String::new()),
        ("b/x.rs".to_string(), String::new()),
    ];
    assert!(crates_missing_from_the_scan(&labels, &both).is_empty());
    // a crate whose name only STARTS like another is not that crate
    let ab = vec![("ab/lib.rs".to_string(), String::new())];
    assert_eq!(crates_missing_from_the_scan(&labels, &ab), vec!["a", "b"]);
}

/// Every site of every file under `src/`, the definitions (write macros, builder functions) being the crates' own.
fn crate_sites(texts: &[(String, String)]) -> Vec<Site> {
    let defs = Defs::of_all(texts);
    texts
        .iter()
        .flat_map(|(name, text)| scan(name, text, &defs))
        .collect()
}

/// The problems the whole guard finds in `texts`: one line per exposed site, `file:line (fn name)`.
fn problems_of(texts: &[(String, String)]) -> Vec<String> {
    crate_sites(texts)
        .iter()
        .filter(|s| s.exposed())
        .map(|s| {
            format!(
                "{}:{} (fn {}): `{}` outside a transaction closure, in a function that is a write: it takes one row and drops the stream, \
                 so a COMMIT that fails afterwards is never read; use `FirstRow::first_row` (the whole answer, its first row), `get_results` or `execute`",
                s.file, s.line, s.function, s.reader
            )
        })
        .collect()
}

/// A write read by a one-row reader outside a transaction: what the real test plants in EVERY crate to prove that the judgement reaches it.
const PLANTED_TRAP: &str = "async fn zz_planted(c: &mut Conn) { diesel::update(t::table).set(a).returning(i).get_result::<i64>(c).await; }";

#[test]
fn no_write_is_read_with_a_reader_that_drops_the_stream_outside_a_transaction() {
    // the scan's EYES: the integration tests of this crate are full of `get_result` calls, writes among them; a scan that finds none of them
    // has lost the ability to see one (the production sources hold NONE since S-RAW-12c: the compiler guard pins them at zero)
    let seen = crate_sites(&texts_of("tests"));
    let seen_writes = seen.iter().filter(|s| s.write || s.tainted).count();
    assert!(
        seen.len() > 100 && seen_writes > 10 && seen.iter().any(|s| s.write),
        "the scan found {} sites and {} of writes in the tests of this crate: it no longer sees a call",
        seen.len(),
        seen_writes
    );
    // the judgement: nothing in any crate's `src/` is exposed. ONE call judges the real sources and a trap planted in EVERY crate together (S-RAW-12d,
    // QF-3: M11 restricted the judgement to the adapter and the real test stayed green, because no source holds a site): the trap of each crate
    // must be named, and nothing else may be
    let texts = crate_texts();
    let mut judged = texts.clone();
    let labels = crates_with_sources();
    for label in &labels {
        judged.push((format!("{label}/zz_planted.rs"), PLANTED_TRAP.to_string()));
    }
    let problems = problems_of(&judged);
    for label in &labels {
        let planted = format!("{label}/zz_planted.rs:1 ");
        assert!(
            problems.iter().any(|p| p.starts_with(&planted)),
            "a trap planted in {label} is not named: the judgement does not reach that crate"
        );
    }
    let real: Vec<&String> = problems
        .iter()
        .filter(|p| !p.contains("/zz_planted.rs:"))
        .collect();
    assert!(
        real.is_empty(),
        "{}",
        real.iter()
            .map(|p| p.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    );
}

// ---- the scan itself, on planted texts (a guard that cannot fail is no guard) ----

fn plant(src: &str) -> Vec<Site> {
    let defs = Defs::of(&blank(src));
    scan("plant.rs", src, &defs)
}

/// How many sites of `src` the guard names.
fn exposed(src: &str) -> usize {
    plant(src).iter().filter(|s| s.exposed()).count()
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

#[test]
fn the_readers_are_the_class_of_the_compiler_guard() {
    // the text guard and the compiler guard name the SAME methods: the readers of this file are the method names of the S-RAW-12c entries
    // of ci/sql-lint/clippy.toml (read here as text; the compiler guard's own canary proves each path resolves)
    let toml = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../ci/sql-lint/clippy.toml"),
    );
    let Ok(toml) = toml else {
        // a tree without ci/ (the standalone export): nothing to compare with
        return;
    };
    let mut named: Vec<&str> = toml
        .lines()
        .filter(|l| l.trim_start().starts_with("{ path = \"diesel"))
        .filter_map(|l| l.split("path = \"").nth(1)?.split('"').next())
        .filter(|p| {
            [
                "RunQueryDsl::get_result",
                "RunQueryDsl::load_stream",
                "RunQueryDsl::load_iter",
                "SaveChangesDsl::save_changes",
                "UpdateAndFetchResults::update_and_fetch",
                "LoadQuery::internal_load",
            ]
            .iter()
            .any(|tail| p.ends_with(tail))
        })
        .filter_map(|p| p.rsplit("::").next())
        .collect();
    named.sort_unstable();
    named.dedup();
    let mut readers: Vec<&str> = READERS.to_vec();
    readers.sort_unstable();
    assert_eq!(
        named, readers,
        "READERS of this file and the S-RAW-12c entries of ci/sql-lint/clippy.toml must be the same methods"
    );
}

// ---- S-RAW-12b QA: the guard attacked (the evasion table, as tests) ----
//
// Three tables. `FLAGGED`: shapes of an autocommit one-row reader on a write that the scan MUST name. `PASSING`: shapes that must NOT be named
// (a read, the whole stream, the transaction forms). `BLIND`: shapes of a real trap (or of a real transaction) that the scan does NOT see
// today: they are RECORDED here as what the scan does, not as what it should do; a stronger scan turns an entry of `BLIND` red, and the
// entry then moves to `FLAGGED` (that is the point: the blind spots are a list, not a surprise). S-RAW-12c moved six entries of `BLIND` to
// `FLAGGED` (the function-level rule, and the readers beyond `get_result`); what is left in `BLIND` is what only the compiler guard sees.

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
    (
        "the one reader of the crate on a write (S-RAW-12c): first_row reads the whole answer",
        "async fn f(c: &mut C) { let id = diesel::insert_into(t::table).values(&r).returning(t::id).first_row::<i64>(c).await?; }",
    ),
    (
        "first_row on a let-bound write, read later (the shape that the function-level rule exists for)",
        "async fn f(c: &mut C) { let upsert = insert_into(t::table).values(x).on_conflict(t::id).do_update().set(a).returning(t::n);\n let n = FilterDsl::filter(upsert, t::n.lt(3)).first_row::<i64>(c).await.optional()?; }",
    ),
    (
        "a function that holds a write read by execute and a read through the crate's reader",
        "async fn f(c: &mut C) { update(t::table).set(a).execute(c).await?; let n: i64 = t::table.count().first_row(c).await?; }",
    ),
];

/// Shapes that the S-RAW-12b scan (the chain rule alone) did NOT see and that S-RAW-12c's function-level rule and wider readers DO: the six
/// entries that moved out of `BLIND` (the QA's B01, B02, B04, B05, B07, B08), and the readers beyond `get_result`.
const PROMOTED: &[(&str, &str)] = &[
    (
        "a write builder bound to a let, read on a later line (B01, the stated limit of S-RAW-12b)",
        "async fn f(c: &mut C) { let q = diesel::insert_into(t::table).values(&r).returning(t::id);\n let id = q.get_result::<i64>(c).await?; }",
    ),
    (
        "the returning moved into the let that already holds the write (B02, the shape of take_day_slot's own text)",
        "async fn f(c: &mut C) { let upsert = insert_into(daily::table).values(x).on_conflict(daily::day).do_update().set(a).returning(daily::sent);\n let n = FilterDsl::filter(upsert, daily::sent.lt(3)).get_result::<i64>(c).await?; }",
    ),
    (
        "the trait method called by path, no leading dot (B04)",
        "async fn f(c: &mut C) { let r = RunQueryDsl::get_result::<i64>(update(t::table).set(a).returning(i), c).await?; }",
    ),
    (
        "the builder constructor imported under another name (B05)",
        "use diesel::insert_into as ins;\nasync fn f(c: &mut C) { let r = ins(t::table).values(x).get_result::<Row>(c).await?; }",
    ),
    (
        "save_changes (diesel-async's `get_result` inside) (B07)",
        "async fn f(c: &mut C) { let r = row.save_changes::<Row>(c).await?; }",
    ),
    (
        "a raw statement (the raw-SQL gates are the guard of that too) (B08)",
        "async fn f(c: &mut C) { let r = sql_query(\"UPDATE t SET a = 1 RETURNING a\").get_result::<R>(c).await?; }",
    ),
    (
        "update_and_fetch by path, the engine of save_changes",
        "async fn f(c: &mut C) { let r = UpdateAndFetchResults::update_and_fetch(c, row).await?; }",
    ),
    (
        "load_stream on a write: the caller may stop at the first row and drop the stream",
        "async fn f(c: &mut C) { let s = update(t::table).set(a).returning(i).load_stream::<i64>(c).await?; }",
    ),
    (
        "load_iter on a write (the blocking cursor)",
        "fn f(c: &mut C) { let s = update(t::table).set(a).returning(i).load_iter::<i64, DefaultLoadingMode>(c)?; }",
    ),
    (
        "the take_day_slot trap re-planted: the statement in a let, `.returning` in it, the reader on a later line",
        "async fn take_day_slot(c: &mut C) { let upsert = diesel::insert_into(daily::table).values(x).on_conflict(daily::day).do_update().set(a).returning(daily::sent);\n let sent = FilterDsl::filter(upsert, daily::sent.lt(3)).get_result::<i64>(c).await.optional()?; }",
    ),
    (
        "insert_call_row re-planted: the let-bound insert read by get_result",
        "async fn insert_call_row(c: &mut C) { let stmt = diesel::insert_into(audit_log::table).values(&row).returning(audit_log::id);\n let id = stmt.get_result::<Uuid>(c).await?; }",
    ),
    // ---- S-RAW-12d: QF-1 (the reader that all the others call) and QF-2 / QF-6 of the S-RAW-12c QA (what the function span and the builder helpers hid)
    (
        "LoadQuery::internal_load by path on a write, the first row taken and the stream dropped (QF-1)",
        "async fn f(c: &mut C) { let s = <_ as LoadQuery<'_, C, i64>>::internal_load(update(t::table).set(a).returning(i), c).await?; }",
    ),
    (
        "LoadQuery::internal_load, the method form of a let-bound write (QF-1)",
        "async fn f(c: &mut C) { let q = insert_into(t::table).values(x).returning(i);\n let s = q.internal_load(c).await?; }",
    ),
    (
        "a nested fn item between the write and the reader (QF-2, t01)",
        "async fn f(c: &mut C) { let q = delete(t::table.filter(a)).returning(i);\n fn nothing() {}\n q.get_result::<i64>(c).await?; }",
    ),
    (
        "a nested fn FIRST, the write bound to a let after it (QF-2, t02)",
        "async fn f(c: &mut C) { fn marker() {}\n let stmt = diesel::delete(t::table).returning(i);\n let r = stmt.get_result::<i64>(c).await; r }",
    ),
    (
        "a nested fn with a body and a where clause between the write and the reader (QF-2)",
        "async fn f(c: &mut C) { let q = delete(t::table).returning(i);\n fn helper<T>(x: [u8; 4]) -> T where T: Default { T::default() }\n q.get_result::<i64>(c).await?; }",
    ),
    (
        "a wrapper function that takes the builder as `impl LoadQuery` (QF-2, s06)",
        "async fn wrapper(q: impl LoadQuery<'static, C, i64> + RunQueryDsl<C> + Send + 'static, c: &mut C) -> QueryResult<i64> { q.get_result::<i64>(c).await }",
    ),
    (
        "a generic function over the builder (QF-2, s07)",
        "async fn generic<Q>(q: Q, c: &mut C) -> QueryResult<i64> where Q: LoadQuery<'static, C, i64> + RunQueryDsl<C> + Send + 'static { q.get_result::<i64>(c).await }",
    ),
    (
        "a helper function that returns the builder, read at its caller (QF-2, s35, the old B03)",
        "fn q() -> impl LoadQuery<'static, C, i64> + RunQueryDsl<C> { update(t::table).set(a).returning(i) }\nasync fn f(c: &mut C) { let r = q().get_result::<i64>(c).await?; }",
    ),
    (
        "the same helper bound to a let first (QF-2)",
        "fn q() -> impl LoadQuery<'static, C, i64> { update(t::table).set(a).returning(i) }\nasync fn f(c: &mut C) { let st = q();\n let r = st.get_result::<i64>(c).await?; }",
    ),
    (
        "a helper that returns the builder under #[cfg(windows)] (QF-6, c07)",
        "fn q() -> impl LoadQuery<'static, C, i64> { update(t::table).set(a).returning(i) }\n#[cfg(windows)]\nasync fn f(c: &mut C) { q().get_result::<i64>(c).await?; }",
    ),
    (
        "a macro that takes the builder as an argument: the reader stands in a macro body (the old B06)",
        "macro_rules! one { ($q:expr, $c:expr) => { $q.get_result::<i64>($c).await } }\nasync fn f(c: &mut C) { let r = one!(update(t::table).set(a).returning(i), c)?; }",
    ),
    (
        "a macro of another crate that reads (its body is judged where it is defined) (x01)",
        "#[macro_export]\nmacro_rules! ext_get { ($q:expr, $c:expr) => { diesel_async::RunQueryDsl::get_result::<uuid::Uuid>($q, $c) }; }",
    ),
];

/// What the scan does NOT see (a real trap, or a real transaction it takes for none). Each entry is a recorded blind spot, and each is seen by
/// the compiler guard (`get_result` anywhere is a line of the pin, whatever the builder or the transaction looks like).
const BLIND: &[(&str, &str)] = &[
    (
        "a builder held in a struct field and read through self (no builder type in the signature)",
        "struct S { q: Box<dyn Run> }\nimpl S { async fn go(self, c: &mut C) { let r = self.q.get_result::<i64>(c).await?; } }",
    ),
    (
        "the connection's own `load` (its name is the safe reader's: not text-checkable)",
        "async fn f(c: &mut C) { let s = c.load(update(t::table).set(a).returning(i)).await?; }",
    ),
    (
        "a function-like proc macro that builds the call from a string",
        "async fn f(c: &mut C) { let r = qa_get!().await?; }",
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
    // S-RAW-12d QA (QF-7 .. QF-10): measured by the QA with the real clippy configuration and this scan on the same planted functions: the compiler
    // layer reports each of them in the configurations that compile them; under a cfg that no configuration satisfies NEITHER layer does
    (
        "QA: a turbofish on the constructor (`has_word(.., \"delete\", '(')` does not match `delete::<_>(`)",
        "async fn f(c: &mut C) { let r = diesel::delete::<_>(t::table.find(1)).get_result::<(i64, i64)>(c).await?; }",
    ),
    (
        "QA: an alias of the constructor imported at module level (the function text holds no write word)",
        "use diesel::delete as del;\nasync fn f(c: &mut C) { let r = del(t::table.find(1)).get_result::<(i64, i64)>(c).await?; }",
    ),
    (
        "QA: a helper that returns the builder under a TYPE ALIAS (its signature names no builder type)",
        "type Stmt = diesel::dsl::delete<diesel::dsl::Find<t::table, i64>>;\nfn mk() -> Stmt { diesel::delete(t::table.find(1)) }\nasync fn f(c: &mut C) { let r = mk().get_result::<(i64, i64)>(c).await?; }",
    ),
    (
        "QA: a user trait that carries the builder bounds, named in the signature (`Q: MyQuery`)",
        "async fn f<Q: MyQuery>(q: Q, c: &mut C) { let r = q.get_result::<(i64, i64)>(c).await?; }",
    ),
    (
        "QA: the builder bounds on the IMPL block, the method signature names nothing",
        "impl<Q> Ext for Q where Q: LoadQuery<'static, C, R> + RunQueryDsl<C> + Send { async fn go(self, c: &mut C) -> QueryResult<R> { self.get_result::<R>(c).await } }",
    ),
    (
        "QA: the reader's NAME passed to a macro as an `ident` (`.$m::<R>(..)`; the call site has `get_result` after a comma)",
        "macro_rules! rd { ($q:expr, $c:expr, $m:ident) => { $q.$m::<R>($c) } }\nasync fn f(c: &mut C) { rd!(update(t::table).set(a).returning(i), c, get_result).await?; }",
    ),
    (
        "QA: a raw identifier (`.r#get_result(..)` is `.get_result(..)` to the compiler; the scan looks for the word after a `.`)",
        "async fn f(c: &mut C) { delete(t::table).returning(i).r#get_result::<i64>(c).await?; }",
    ),
    (
        "QA: a raw BYTE string ending in a backslash (`br\"\\\"`): the blanker does not take it for a raw string and swallows the code up to the next quote",
        "async fn f(c: &mut C) { let _x = br\"\\\"; delete(t::table).returning(i).get_result::<i64>(c).await?; let _y = \"z\"; }",
    ),
];

// ---- the function-level rule (S-RAW-12c: the rule the S-RAW-12b QA proposed as `strong_sites`, now THE rule of `scan`) ----
//
// A reader outside a transaction closure, in a function whose text mentions ANY write word (`insert_into(`, `update(`, `delete(`,
// `returning(`, `on_conflict(`, `values(`, `save_changes`, `update_and_fetch`, `sql_query(`), is named, whatever the builder looks like at the
// call: a builder bound to a `let`, an alias of the constructor, a path call, `save_changes`, a raw statement. The price is the false positive
// of a function that holds a write read by `execute` AND an autocommit read by a one-row reader; the sources hold none (the QA measured 0
// on the S-RAW-12b tree; S-RAW-7b added two reads, which are `first_row` now).

#[test]
fn the_function_level_rule_costs_nothing_on_the_sources_and_names_what_the_chain_rule_missed() {
    // the sources: the rule names nothing (the real test above); report how many reader sites there are at all (none since S-RAW-12c: every
    // reader is `first_row`), so the number is in the log of every run
    let texts = crate_texts();
    let sites = crate_sites(&texts);
    eprintln!(
        "{} reader site(s) in src/ of the workspace, {} exposed",
        sites.len(),
        sites.iter().filter(|s| s.exposed()).count()
    );
    assert!(sites.iter().all(|s| !s.exposed()));
    // what the chain rule alone does not see, the function-level rule names, one by one (the shapes that moved out of BLIND)
    let chain_only: Vec<&str> = PROMOTED
        .iter()
        .filter(|(_, src)| plant(src).iter().all(|s| !(s.write && !s.in_transaction)))
        .map(|(name, _)| *name)
        .collect();
    assert!(
        chain_only.len() >= 8,
        "the promoted shapes are the ones the chain rule alone misses: {chain_only:?}"
    );
}

#[test]
fn qa_attack_every_shape_that_must_be_flagged_is_flagged() {
    let missed: Vec<&str> = FLAGGED
        .iter()
        .chain(PROMOTED.iter())
        .filter(|(_, src)| exposed(src) == 0)
        .map(|(name, _)| *name)
        .collect();
    assert!(
        missed.is_empty(),
        "the scan does not name these ({} of {}): {missed:?}",
        missed.len(),
        FLAGGED.len() + PROMOTED.len()
    );
    assert!(FLAGGED.len() + PROMOTED.len() >= 30);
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

// ---- S-RAW-12d QA: the lexer (`blank`) and the body finder (`fn_items`), held by tests. The QA's own mutants of them survived the 12d suite: a raw string
// (`r#"x"y"#`), a backslash in a string, a char literal that is a quote (`'"'`), a nested block comment and a brace inside a bracket of a signature could
// each be broken with every test green (QA mutants 101 to 104 and 107). Each test below is a source on which the broken lexer hides the reader or loses the
// function, and the real one names it.

#[test]
fn qa_a_raw_string_with_a_quote_inside_is_blanked_whole() {
    let src = r##"async fn f(c: &mut C) { let s = r#"x"y"#; delete(t::table).returning(i).get_result::<i64>(c).await?; }"##;
    assert_eq!(
        exposed(src),
        1,
        "a raw string holding a quote hid the reader after it"
    );
}

#[test]
fn qa_an_escaped_quote_does_not_end_a_string() {
    let src = r#"async fn f(c: &mut C) { let s = "a\"b"; delete(t::table).returning(i).get_result::<i64>(c).await?; }"#;
    assert_eq!(
        exposed(src),
        1,
        "an escaped quote ended the string and the rest was read as one"
    );
}

#[test]
fn qa_a_char_literal_of_a_double_quote_does_not_start_a_string() {
    let src = r#"async fn f(c: &mut C) { let q = '"'; delete(t::table).returning(i).get_result::<i64>(c).await?; }"#;
    assert_eq!(
        exposed(src),
        1,
        "a char literal `'\"'` started a string that swallowed the reader"
    );
}

#[test]
fn qa_a_nested_block_comment_is_one_comment() {
    let src = "async fn f(c: &mut C) { /* outer /* inner */ y.get_result::<i64>(c) */ let _ = 1; }";
    assert!(
        plant(src).is_empty(),
        "the text after the inner `*/` of a nested comment was read as code: {:?}",
        plant(src)
    );
}

#[test]
fn qa_a_brace_inside_a_bracket_of_the_signature_is_not_the_body() {
    let src = "async fn f(x: [u8; { 3 }], c: &mut C) { delete(t::table).returning(i).get_result::<i64>(c).await?; }";
    let sites = plant(src);
    assert_eq!(sites.len(), 1);
    assert_eq!(
        sites[0].function, "f",
        "the `{{ 3 }}` of an array length was taken for the body and the real body is outside every function"
    );
    assert!(sites[0].exposed());
}

#[test]
fn qa_a_transaction_wrapper_of_another_name_is_a_false_positive() {
    // a real transaction behind a helper of the crate (`run_in_tx`): the scan names it (the cost of a name-based rule)
    let src = "async fn f(c: &mut C) { run_in_tx(c, async |tx| { update(t::table).set(a).returning(i).get_result::<i64>(tx).await }).await?; }";
    assert_eq!(exposed(src), 1);
}

#[test]
fn a_helper_that_took_the_transaction_s_connection_is_named_wherever_it_is_called_from() {
    // S-RAW-12b allow-listed `insert_token`, `bump_policy` and `bump_version` (helpers called inside a transaction) and QA N1 / N2 pinned how
    // that list was checked. There is no list any more: a helper whose text reads its write with a one-row reader is NAMED, whoever calls it,
    // in which file, with whatever name (a second function of an old helper's name included): it reads with `first_row` instead.
    let helper = "async fn bump_policy(tx: &mut C, id: Uuid) -> QueryResult<i64> { update(t::table).set(a).returning(t::v).get_result::<i64>(tx).await }";
    assert_eq!(exposed(helper), 1);
    let texts = crate_texts();
    assert!(problems_of(&texts).is_empty(), "the tree is clean");
    // the same helper, as a second function of an old helper's name in an old helper's file, and in another crate
    for file in [
        "vezha-adapter-postgres/policy.rs",
        "vezha-adapter-postgres/channels.rs",
        "vezha-backend/main.rs",
    ] {
        let mut planted = texts.clone();
        let target = planted
            .iter_mut()
            .find(|(f, _)| f == file)
            .unwrap_or_else(|| panic!("{file}"));
        target.1.push_str(&format!("\nimpl Other {{ {helper} }}\n"));
        let problems = problems_of(&planted);
        assert!(
            problems.iter().any(|p| p.contains(file)),
            "{file}: {problems:?}"
        );
    }
}

#[test]
fn qa_a_new_autocommit_write_in_a_new_file_is_caught() {
    let mut texts = crate_texts();
    texts.push((
        "brand_new.rs".to_string(),
        "async fn fresh(c: &mut Conn) { update(t::table).set(a).returning(i).get_result::<i64>(c).await; }"
            .to_string(),
    ));
    let problems = problems_of(&texts);
    assert!(
        problems.iter().any(|p| p.starts_with("brand_new.rs:1")),
        "{problems:?}"
    );
}

#[test]
fn a_new_autocommit_write_in_a_new_crate_is_caught_and_the_one_row_reader_of_the_crate_is_not_a_site()
 {
    // QF-6 of the S-RAW-12b QA: the scan covers every crate of the workspace, not only the adapter
    let mut texts = crate_texts();
    texts.push((
        "a-new-crate/lib.rs".to_string(),
        "async fn fresh(c: &mut Conn) { update(t::table).set(a).returning(i).get_result::<i64>(c).await; }"
            .to_string(),
    ));
    assert!(
        problems_of(&texts)
            .iter()
            .any(|p| p.starts_with("a-new-crate/lib.rs:1")),
        "a new crate is judged"
    );
    // `first_row` is the reader of the crate: the same statement read by it is no site, in a function that is a write or not
    assert!(
        plant("async fn fresh(c: &mut Conn) { update(t::table).set(a).returning(i).first_row::<i64>(c).await; }").is_empty()
    );
    assert!(
        plant("async fn fresh(c: &mut Conn) { insert_into(t::table).values(x).returning(i).first_row::<i64>(c).await; }").is_empty()
    );
}

#[test]
fn every_reader_of_the_class_is_named_outside_a_transaction_and_not_inside_one() {
    for reader in READERS {
        let outside = format!(
            "async fn f(c: &mut C) {{ let s = update(t::table).set(a).returning(i).{reader}(c).await?; }}"
        );
        assert_eq!(exposed(&outside), 1, "{reader}");
        let inside = format!(
            "async fn f(c: &mut C) {{ c.transaction::<_, E, _>(async |tx| {{ update(t::table).set(a).returning(i).{reader}(tx).await }}).await?; }}"
        );
        assert_eq!(exposed(&inside), 0, "{reader} inside a transaction");
        // the path form
        let path = format!(
            "async fn f(c: &mut C) {{ let s = X::{reader}(update(t::table).set(a).returning(i), c).await?; }}"
        );
        assert_eq!(exposed(&path), 1, "{reader} by path");
        // its own definition is no call
        let definition = format!("pub fn {reader}(self) {{ update(t) }}");
        assert!(plant(&definition).is_empty(), "{reader} as a definition");
    }
}

#[test]
fn a_reader_in_a_function_that_names_no_write_is_not_named_and_its_neighbours_do_not_taint_it() {
    // the function-level rule judges the text of ONE function: a plain read beside a function that writes is quiet (S-RAW-12c: the rule must
    // not become "every file that has a write anywhere")
    let src = r#"
async fn writes(c: &mut C) { update(t::table).set(a).execute(c).await?; }
async fn reads(c: &mut C) { let n: i64 = t::table.count().get_result(c).await?; }
async fn writes_again(c: &mut C) { insert_into(t::table).values(x).execute(c).await?; }
"#;
    let sites = plant(src);
    assert_eq!(sites.len(), 1);
    assert_eq!(sites[0].function, "reads");
    assert!(
        !sites[0].write && !sites[0].tainted && !sites[0].exposed(),
        "{sites:?}"
    );
    // the same read in the function that writes IS named: it is read with `first_row` there
    let tainted = "async fn both(c: &mut C) { update(t::table).set(a).execute(c).await?; let n: i64 = t::table.count().get_result(c).await?; }";
    let sites = plant(tainted);
    assert_eq!(sites.len(), 1);
    assert!(sites[0].tainted && sites[0].exposed(), "{sites:?}");
}

#[test]
fn a_reader_inside_a_cfg_test_module_of_src_is_judged_like_any_other() {
    // the scan reads the TEXT of every file under `src/`: test modules of the sources are not exempt (the compiler guard compiles only
    // `--lib --bins`, so for such a module this scan is the only judge)
    let src = r#"
#[cfg(test)]
mod tests {
    async fn t(c: &mut C) { insert_into(t::table).values(x).returning(i).get_result::<i64>(c).await.unwrap(); }
    async fn read(c: &mut C) { let n: i64 = t::table.count().get_result(c).await.unwrap(); }
}
"#;
    let sites = plant(src);
    assert_eq!(sites.len(), 2);
    assert_eq!(sites.iter().filter(|s| s.exposed()).count(), 1, "{sites:?}");
}

#[test]
fn a_reader_that_stands_in_a_macro_body_is_found_by_the_function_level_rule_of_the_function_that_uses_it()
 {
    // a write macro used in a function taints that function: its reader outside a transaction is named even though the builder's text is in
    // the macro (the chain rule alone names it only when the call chain itself mentions the macro)
    let src = r#"
macro_rules! take { () => { diesel::insert_into(t::table).values(x).on_conflict(t::id).do_nothing() } }
async fn f(c: &mut C) {
    let stmt = take!();
    let n = FilterDsl::filter(stmt, t::n.lt(3)).get_result::<i64>(c).await.optional()?;
}
"#;
    let sites = plant(src);
    assert_eq!(sites.len(), 1);
    assert!(!sites[0].write, "the chain is the bare name: {sites:?}");
    assert!(sites[0].tainted && sites[0].exposed(), "{sites:?}");
}

// ---- S-RAW-12d: the function item by brace matching (QF-2 of the S-RAW-12c QA) ----

#[test]
fn the_function_span_is_found_by_brace_matching_not_by_the_next_fn() {
    let code = blank(
        "pub async fn outer(c: &mut C, a: [u8; 4]) -> R where F: Fn(i32) -> i32 {\n let q = x;\n fn inner() { let z = 1; }\n q.go(c)\n}\ntrait T { fn declared(&self); fn with_default(&self) { } }\nlet p: fn(i32) -> i32 = f;\n",
    );
    let items = fn_items(&code);
    let names: Vec<&str> = items.iter().map(|f| f.name.as_str()).collect();
    // `fn(i32)` (a pointer type) and `fn declared(&self);` (no body) are not items
    assert_eq!(names, vec!["outer", "inner", "with_default"]);
    let outer = &items[0];
    let go = code.find("q.go").expect("the call");
    let (outermost, innermost) = enclosing(&items, go);
    // the call is after the nested fn: its function is `outer`, and `outer`'s text still holds the nested one
    assert_eq!(outermost.map(|f| f.name.as_str()), Some("outer"));
    assert_eq!(innermost.map(|f| f.name.as_str()), Some("outer"));
    assert!(
        outer.close > items[1].close,
        "the outer function ends after the nested one"
    );
    let inside = code.find("let z").expect("inside the nested fn");
    let (outermost, innermost) = enclosing(&items, inside);
    assert_eq!(outermost.map(|f| f.name.as_str()), Some("outer"));
    assert_eq!(innermost.map(|f| f.name.as_str()), Some("inner"));
}

#[test]
fn a_reader_outside_every_function_body_is_exposed() {
    // an item initialiser or a macro body: the builder is somebody else's, so the reader is named whatever the text around it holds
    let src = "static GO: fn() = || { let r = q.get_result::<i64>(c); };\nmacro_rules! m { ($q:expr) => { $q.load_stream::<i64>(c) } }\n";
    let sites = plant(src);
    assert_eq!(sites.len(), 2, "{sites:?}");
    assert!(sites.iter().all(|s| s.tainted && s.exposed()), "{sites:?}");
    assert!(sites.iter().all(|s| s.function == "<none>"), "{sites:?}");
}

#[test]
fn a_signature_that_names_no_builder_does_not_taint_a_read() {
    // the signature rule costs a read nothing: a function that takes a plain connection and a key
    let src = "async fn read(c: &mut C, id: Uuid) -> QueryResult<i64> { t::table.select(t::n).get_result::<i64>(c).await }";
    let sites = plant(src);
    assert_eq!(sites.len(), 1);
    assert!(!sites[0].exposed(), "{sites:?}");
    // the same function with a builder parameter is named
    let wrapper = "async fn read(c: &mut C, q: impl LoadQuery<'static, C, i64> + Send) -> QueryResult<i64> { q.get_result::<i64>(c).await }";
    assert_eq!(exposed(wrapper), 1);
    // a function that RETURNS a builder is a builder helper, and a call of it is a write wherever it stands
    let helper = "fn pick() -> impl RunQueryDsl<C> { t::table.select(t::n) }\nasync fn go(c: &mut C) { let r = pick().get_result::<i64>(c).await?; }";
    assert_eq!(exposed(helper), 1);
    // ... in the CHAIN of the call (the rule of the chain, not only the text of the function: the site says `write`)
    assert!(plant(helper)[0].write, "{:?}", plant(helper));
    // a bound of the `where` clause is not the return type (`FirstRow::first_row` returns a future and has `where Self: LoadQuery`)
    let bound = "fn first_row<U>(self, c: &mut C) -> impl Future<Output = QueryResult<U>> + Send where Self: LoadQuery<'static, C, U> { go() }\nasync fn go(c: &mut C) { let r = t::table.count().first_row(c).await?; let n = t::table.count().get_result::<i64>(c).await?; }";
    assert_eq!(exposed(bound), 0);
    // a function that has a builder type in a PARAMETER only is no helper
    let not_helper = "fn pick(q: impl RunQueryDsl<C>) -> i64 { 1 }\nasync fn go(c: &mut C) { let r = pick(x).get_result::<i64>(c).await?; }";
    assert_eq!(exposed(not_helper), 0);
}

#[test]
fn the_real_tree_has_no_builder_helper_and_no_builder_signature_that_a_reader_could_hide_in() {
    // the sources hold no reader at all (the compiler pin is zero), so the two new rules cost nothing; this records what they would apply to
    let texts = crate_texts();
    let defs = Defs::of_all(&texts);
    eprintln!(
        "{} write macro(s) and {} builder-returning function(s) in the sources",
        defs.macros.len(),
        defs.builders.len()
    );
    assert!(
        defs.builders.is_empty(),
        "a function that returns a query builder now exists: its callers' readers are judged as writes: {:?}",
        defs.builders
    );
}

// ---- S-RAW-12d: the evasion corpus held against the text layer ----

/// A file of `ci/sql-lint/` (None for a tree without it, the standalone export).
fn ci_sql_lint(file: &str) -> Option<String> {
    fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../ci/sql-lint")
            .join(file),
    )
    .ok()
}

/// The rows of `ci/sql-lint/corpus.txt`: (id, compiler column, text column).
fn corpus_rows(table: &str) -> Vec<(String, String, String)> {
    table
        .lines()
        .filter_map(|line| {
            let line = line.split('#').next().unwrap_or("").trim();
            let parts: Vec<&str> = line.split_whitespace().collect();
            (!parts.is_empty()).then(|| {
                assert_eq!(
                    parts.len(),
                    3,
                    "a corpus row is `<id> <compiler> <text>`: {line:?}"
                );
                (
                    parts[0].to_string(),
                    parts[1].to_string(),
                    parts[2].to_string(),
                )
            })
        })
        .collect()
}

/// `(id, first line, last line)` of the `// SHAPE <id>` blocks of the corpus source.
fn corpus_blocks(source: &str) -> Vec<(String, usize, usize)> {
    let lines: Vec<&str> = source.lines().collect();
    let marks: Vec<(String, usize)> = lines
        .iter()
        .enumerate()
        .filter_map(|(n, l)| {
            l.strip_prefix("// SHAPE ")
                .and_then(|rest| rest.split_whitespace().next())
                .map(|id| (id.to_string(), n + 1))
        })
        .collect();
    marks
        .iter()
        .enumerate()
        .map(|(i, (id, first))| {
            let last = marks.get(i + 1).map_or(lines.len(), |(_, next)| next - 1);
            (id.clone(), *first, last)
        })
        .collect()
}

#[test]
fn the_evasion_corpus_is_answered_by_the_text_layer_as_its_table_says() {
    let (source, table) = (
        ci_sql_lint("corpus-adapter.rs.in"),
        ci_sql_lint("corpus.txt"),
    );
    let (Some(source), Some(table)) = (source, table) else {
        // only a tree without ci/sql-lint (the standalone export) may skip: a tree that HAS the directory must have both files
        assert!(
            ci_sql_lint("clippy.toml").is_none(),
            "ci/sql-lint exists and the corpus files are missing"
        );
        return;
    };
    let rows = corpus_rows(&table);
    let blocks = corpus_blocks(&source);
    // the two files describe the same shapes (a `manual:` row has no block: it needs a crate of its own)
    let mut marked: Vec<&str> = blocks.iter().map(|(id, _, _)| id.as_str()).collect();
    marked.sort_unstable();
    let mut listed: Vec<&str> = rows
        .iter()
        .filter(|(_, compiler, _)| !compiler.starts_with("manual:"))
        .map(|(id, _, _)| id.as_str())
        .collect();
    listed.sort_unstable();
    assert_eq!(
        marked, listed,
        "the markers of the corpus source and the rows of the table must be the same shapes"
    );
    assert!(
        marked.windows(2).all(|w| w[0] != w[1]),
        "a shape is listed twice"
    );
    // the scan of the whole corpus text, as the crate's sources are scanned
    let sites = plant(&source);
    let named = |id: &str| -> bool {
        let (_, first, last) = blocks.iter().find(|(b, _, _)| b == id).expect("a block");
        sites
            .iter()
            .any(|s| s.exposed() && s.line >= *first && s.line <= *last)
    };
    let (mut expected_named, mut actual_named): (Vec<&str>, Vec<&str>) = (Vec::new(), Vec::new());
    let (mut named_n, mut quiet_n, mut neither) = (0, 0, Vec::new());
    for (id, compiler, text) in &rows {
        if compiler.starts_with("manual:") {
            continue;
        }
        let want = match text.as_str() {
            "named" => true,
            "quiet" | "control" => false,
            other => panic!("{id}: the text column is named, quiet or control, not {other}"),
        };
        if want {
            expected_named.push(id.as_str());
        }
        if named(id) {
            actual_named.push(id.as_str());
        }
        if want {
            named_n += 1;
        } else {
            quiet_n += 1;
        }
        // a hole: neither layer catches it, and it is no control
        if (compiler == "-" || compiler.starts_with("cfg:")) && text == "quiet" {
            neither.push(id.as_str());
        }
    }
    eprintln!(
        "corpus: {} shapes in the source, the scan names {named_n} and leaves {quiet_n}",
        blocks.len()
    );
    assert_eq!(
        actual_named, expected_named,
        "the shapes that the scan names (left) and the shapes that the table says it names (right) differ"
    );
    assert!(neither.is_empty(), "NEITHER layer catches: {neither:?}");
    // the shapes that this slice exists for are in the table and are caught by both layers
    for id in [
        "s22", "s22b", "s22c", "s29", "t01", "t02", "c07", "s35", "s36", "s06", "s07", "s10",
    ] {
        let row = rows
            .iter()
            .find(|(r, _, _)| r == id)
            .unwrap_or_else(|| panic!("{id} is not in the corpus table"));
        assert_eq!(row.2, "named", "{id}");
        assert!(named(id), "{id}");
    }
    for id in ["s22", "s22b", "s22c", "s29"] {
        let row = rows.iter().find(|(r, _, _)| r == id).expect("a row");
        assert!(
            row.1.ends_with("LoadQuery::internal_load"),
            "{id}: the compiler column must name internal_load"
        );
    }
}
