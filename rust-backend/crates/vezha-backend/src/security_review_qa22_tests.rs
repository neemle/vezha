//! VEZHA-22 QA (independent): tests for two FIXED claims of the backend security review that had
//! no pinning test of their own, written from the code and not from the dev's table.
//!
//! * D / E, the route inventory of streams: every route that streams (a WebSocket upgrade or a
//!   server-sent-events response) ignores a `?token=` query, is covered by the 60 s session
//!   watchdog and, for the upgrades, runs the Origin check before it reads the credential. The
//!   routes are those of the pinned router inventory (`route_inventory.snap`), classified from
//!   the source text of their handlers, and the count of every streaming construct in
//!   `main.rs` is pinned too, so a NEW streaming route (or one that moved its stream into a
//!   helper) breaks the test instead of passing unseen. The audit function is itself tested
//!   with planted bad handlers, so a scanner that stopped seeing anything fails here.
//! * H, the local verification of the admin role: forged tokens (`alg: none` in every case
//!   spelling, a header whose algorithm was swapped, a payload swapped under a valid signature,
//!   a stripped or truncated signature, hostile `kid` values) are never `Admin`, and a genuine
//!   token still is (the control that proves the forging helper is not what makes them fail).
//!
//! All plain tier: no database, the identity provider is the in-process stub.
//!
//! ## Limits of the source scanners (read before trusting or changing them)
//!
//! The D / E audit reads the TEXT of `main.rs`; it is a tripwire, not a proof.
//!
//! * Comments are stripped (`code_of`: whole-line and trailing `//` comments, nested `/* */`
//!   blocks), but **string literals are kept** (a marker such as `text/event-stream` is looked
//!   for inside them), so a streaming marker, a watchdog call or an Origin check that only appears
//!   in a string literal fools the scanner; so does dead code (a call after `return`, in a
//!   never-taken branch, or in an unused helper of the same function).
//! * The credential read is found by name (`extract_streaming_token(`, `extract_bearer_token(`);
//!   a handler that reads the credential through a new helper reads "no credential" and fails
//!   loudly (the safe direction).
//! * The query field is found as `.token`: the destructuring form
//!   `Query(StreamingTokenQuery { token })` has no `.token` and is therefore flagged separately
//!   (`{ token` after a query struct name); any other way to name the field (a `let` pattern on
//!   another struct, a renamed field) is NOT seen. The count of `token: Option<String>` fields
//!   (3) is the second net for that.
//! * Calls to `extract_streaming_token(` are blanked up to their first `)`, so an argument that
//!   itself contains a `)` (`&query.token.clone().unwrap_or(String::new())`) leaves a stray
//!   `.token` that is reported as a violation (a false alarm, the safe direction).
//! * A handler is found by `\nasync fn name` / `\nfn name` and ends at the first `\n}\n`:
//!   it must be a top-level function of `main.rs` (column 0). **Moving a handler out of
//!   `main.rs`** (the hexagonal refactor of the backend) makes `function_text` return `None` and
//!   the tests PANIC with "source not found": loud on purpose. Whoever moves the handler must
//!   point `MAIN_SOURCE` / `function_text` at the new file, not delete the test.
//! * The six streams are those of the pinned router inventory; a streaming route added through
//!   a helper that is not a routed handler is seen only by the construct COUNTS of
//!   `the_streaming_constructs_of_the_router_are_exactly_the_audited_ones`.
//!
//! The scanner has self-tests below (`the_audit_sees_...`, `the_comment_stripper_...`) with
//! planted bad inputs: when you change the scanner, make a planted input fail it first.

use super::oidc_stub::*;
use super::*;

const MAIN_SOURCE: &str = crate::source_corpus::MAIN;

/// The six handlers that hold a connection open after the credential was checked (D, E). The bool is
/// "checks the Origin first": since the VEZHA-22 fix batch (QA-4) it is true for all six, the two SSE
/// streams included (it was false for them: the "pinned defect" this table flipped).
const WATCHED_STREAMS: [(&str, bool); 6] = [
    ("stream_admin_dashboard", true),
    ("ws_terminal", true),
    ("ws_vnc", true),
    ("ws_docker_exec", true),
    ("stream_live_telemetry", true),
    ("stream_historical_metrics", true),
];

/// The text of the top-level `fn name` of `source`: from its `fn` to its closing brace at column 0.
fn function_text<'a>(source: &'a str, name: &str) -> Option<&'a str> {
    for prefix in ["\nasync fn ", "\nfn "] {
        let head = format!("{prefix}{name}");
        let mut from = 0;
        while let Some(found) = source[from..].find(&head) {
            let at = from + found;
            if matches!(
                source.as_bytes().get(at + head.len()),
                Some(b'(') | Some(b'<')
            ) {
                let end = source[at + 1..]
                    .find("\n}\n")
                    .map_or(source.len(), |e| at + 1 + e + 3);
                return Some(&source[at + 1..end]);
            }
            from = at + head.len();
        }
    }
    None
}

/// The text without its comments: `//` to the end of the line (whole-line or trailing, doc
/// comments included) and nested `/* */` blocks (their newlines are kept). String literals
/// (plain, raw, byte) and character literals are copied as they are, so a `//` inside a URL
/// string is no comment and a marker inside a string is still seen (see the module doc).
fn code_of(text: &str) -> String {
    let c: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < c.len() {
        let next = c.get(i + 1).copied();
        match c[i] {
            '/' if next == Some('/') => {
                while i < c.len() && c[i] != '\n' {
                    i += 1;
                }
            }
            '/' if next == Some('*') => {
                let mut depth = 1;
                i += 2;
                while i < c.len() && depth > 0 {
                    if c[i] == '/' && c.get(i + 1) == Some(&'*') {
                        depth += 1;
                        i += 2;
                    } else if c[i] == '*' && c.get(i + 1) == Some(&'/') {
                        depth -= 1;
                        i += 2;
                    } else {
                        if c[i] == '\n' {
                            out.push('\n');
                        }
                        i += 1;
                    }
                }
            }
            'r' if (next == Some('"') || next == Some('#'))
                && !out.ends_with(|p: char| p.is_alphanumeric() || p == '_') =>
            {
                // a raw string `r#"..."#`, or just an identifier that starts with r
                let mut j = i + 1;
                let mut hashes = 0;
                while c.get(j) == Some(&'#') {
                    hashes += 1;
                    j += 1;
                }
                if c.get(j) != Some(&'"') {
                    out.push('r');
                    i += 1;
                    continue;
                }
                j += 1;
                while j < c.len() {
                    if c[j] == '"' && (0..hashes).all(|h| c.get(j + 1 + h) == Some(&'#')) {
                        j += 1 + hashes;
                        break;
                    }
                    j += 1;
                }
                out.extend(&c[i..j.min(c.len())]);
                i = j;
            }
            '"' => {
                let mut j = i + 1;
                while j < c.len() && c[j] != '"' {
                    j += if c[j] == '\\' { 2 } else { 1 };
                }
                let end = (j + 1).min(c.len());
                out.extend(&c[i..end]);
                i = end;
            }
            '\'' => {
                // a character literal ('x', '\n', '"') or a lifetime ('a)
                let end = if next == Some('\\') {
                    c.get(i + 3..).and_then(|rest| {
                        rest.iter()
                            .position(|&ch| ch == '\'')
                            .map(|e| i + 3 + e + 1)
                    })
                } else if c.get(i + 2) == Some(&'\'') {
                    Some(i + 3)
                } else {
                    None
                };
                let end = end.unwrap_or(i + 1);
                out.extend(&c[i..end]);
                i = end;
            }
            ch => {
                out.push(ch);
                i += 1;
            }
        }
    }
    out
}

/// Everything wrong with a streaming handler, as a list of sentences (empty = fine).
fn audit_stream_handler(name: &str, text: &str, checks_origin: bool) -> Vec<String> {
    let mut problems = Vec::new();
    let mut code = code_of(text);
    if !code.contains("session_watchdog(") {
        problems.push(format!(
            "{name}: no session watchdog (run_ws_with_session_watchdog / session_watchdog)"
        ));
    }
    let credential = ["extract_streaming_token(", "extract_bearer_token("]
        .iter()
        .filter_map(|reader| code.find(reader))
        .min();
    if credential.is_none() {
        problems.push(format!("{name}: reads no credential"));
    }
    if checks_origin {
        match (code.find("require_allowed_ws_origin("), credential) {
            (None, _) => problems.push(format!("{name}: no Origin check")),
            (Some(origin), Some(credential)) if origin > credential => problems.push(format!(
                "{name}: the Origin check comes after the credential"
            )),
            _ => {}
        }
    }
    // the one allowed mention of a query field is the argument that `extract_streaming_token`
    // ignores: blank those calls out (wrapped or not), then no `.token` may be left
    while let Some(start) = code.find("extract_streaming_token(") {
        let end = code[start..]
            .find(')')
            .map_or(code.len(), |e| start + e + 1);
        code.replace_range(start..end, "");
    }
    for line in code.lines().filter(|line| line.contains(".token")) {
        problems.push(format!("{name}: reads a token field: {}", line.trim()));
    }
    // the destructuring form `Query(StreamingTokenQuery { token })` has no `.token`
    let squeezed = code.split_whitespace().collect::<Vec<_>>().join(" ");
    for pattern in ["{ token }", "{ token,", "{ token:"] {
        if squeezed.contains(pattern) {
            problems.push(format!(
                "{name}: destructures a token field of a query struct ({pattern})"
            ));
        }
    }
    for reader in ["uri().query", "query_string", "RawQuery"] {
        if code.contains(reader) {
            problems.push(format!("{name}: reads the raw query ({reader})"));
        }
    }
    problems
}

/// `(path, handler)` of every `route` row of the pinned inventory.
fn routed_handlers() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for row in crate::route_inventory_tests::inventory().lines() {
        let Some(rest) = row.strip_prefix("route ") else {
            continue;
        };
        let (path, handlers) = rest.split_once(" => ").expect("a route row");
        for handler in handlers.split(',') {
            let (_, name) = handler.split_once(':').expect("method:handler");
            out.push((path.to_string(), name.to_string()));
        }
    }
    out
}

fn count_code(needle: &str) -> usize {
    code_of(MAIN_SOURCE).matches(needle).count()
}

#[test]
fn every_streaming_route_is_watched_ignores_the_query_token_and_checks_the_origin() {
    let routed = routed_handlers();
    assert!(routed.len() > 100, "the inventory looks empty");
    let mut problems = Vec::new();
    for (name, checks_origin) in WATCHED_STREAMS {
        assert!(
            routed.iter().any(|(_, handler)| handler == name),
            "{name} is not a routed handler any more: the inventory of streams is stale"
        );
        let text = function_text(MAIN_SOURCE, name)
            .unwrap_or_else(|| panic!("{name}: the handler's source was not found in main.rs"));
        problems.extend(audit_stream_handler(name, text, checks_origin));
    }
    // no OTHER routed handler streams: none holds the markers of a stream
    for (path, handler) in &routed {
        if WATCHED_STREAMS.iter().any(|(name, _)| name == handler) {
            continue;
        }
        let text = function_text(MAIN_SOURCE, handler)
            .unwrap_or_else(|| panic!("{handler} ({path}): handler source not found in main.rs"));
        let code = code_of(text);
        for marker in [
            "WebSocketUpgrade",
            "on_upgrade(",
            "Sse::new(",
            "Sse<",
            "text/event-stream",
            "Body::from_stream(",
            "StreamBody",
        ] {
            if code.contains(marker) {
                problems.push(format!(
                    "{handler} ({path}) holds `{marker}` but is not in WATCHED_STREAMS: a new streaming route has to be audited"
                ));
            }
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// The constructs that make a connection long-lived, counted over the whole of `main.rs` (code
/// lines only): a stream moved into a helper, or a second one added, changes a count.
#[test]
fn the_streaming_constructs_of_the_router_are_exactly_the_audited_ones() {
    assert_eq!(count_code("ws: WebSocketUpgrade"), 4, "upgrade handlers");
    assert_eq!(count_code(".on_upgrade("), 4, "upgrades");
    assert_eq!(count_code("Sse::new("), 2, "SSE responses");
    assert_eq!(
        count_code("Body::from_stream("),
        1,
        "streamed bodies (the unauthenticated agent download of VEZHA-225: a finite file)"
    );
    assert_eq!(count_code("text/event-stream"), 0, "hand-made SSE");
    // the credential readers: the streams go through `extract_streaming_token`, and no handler
    // takes a token from the query by another way
    assert_eq!(
        count_code("token: Option<String>"),
        3,
        "the number of query structs with a `token: Option<String>` field in main.rs changed. A new \
         one is a candidate for a token in the URL (finding D): find the struct, find its handler, \
         and if it is a stream make sure it passes the field only to `extract_streaming_token` (which \
         ignores it) or never reads it, add the handler to WATCHED_STREAMS if it streams; only then \
         update this number (3 = `HistoricalMetricsStreamQuery`, \
         `LiveTelemetryQuery`, `StreamingTokenQuery`)"
    );
    assert_eq!(
        count_code("extract_streaming_token(&headers"),
        5,
        "the number of calls `extract_streaming_token(&headers` in main.rs changed. Five = the two \
         SSE streams and the terminal, vnc and docker-exec upgrades (the dashboard reads the header \
         or cookie directly). A new call is a new handler that takes a streaming credential: audit \
         it, add it to WATCHED_STREAMS if it streams, then update this number; a call that went \
         missing means a handler stopped using the shared reader: find out why before lowering it"
    );
}

#[test]
fn the_audit_sees_a_handler_without_a_watchdog_an_origin_check_or_with_a_query_token() {
    let good = "async fn ws_x(ws: WebSocketUpgrade, headers: HeaderMap, q: Q) {\n\
                require_allowed_ws_origin(&state, &headers)?;\n\
                let token = extract_streaming_token(&headers,\n    &q.token)\n    .ok_or(1)?;\n\
                ws.on_upgrade(move |s| run_ws_with_session_watchdog(a, b, c, s))\n}\n";
    assert_eq!(
        audit_stream_handler("ws_x", good, true),
        Vec::<String>::new()
    );

    let no_watchdog = good.replace("run_ws_with_session_watchdog(a, b, c, s)", "serve(s)");
    assert_eq!(audit_stream_handler("ws_x", &no_watchdog, true).len(), 1);
    // a watchdog that only a comment mentions is none
    let commented = no_watchdog.replace("serve(s)", "serve(s)\n// run_ws_with_session_watchdog(");
    assert_eq!(audit_stream_handler("ws_x", &commented, true).len(), 1);

    let no_origin = good.replace("require_allowed_ws_origin(&state, &headers)?;", "");
    assert_eq!(audit_stream_handler("ws_x", &no_origin, true).len(), 1);
    // a handler declared as not checking the Origin needs none (no route is declared so any more)
    assert!(audit_stream_handler("ws_x", &no_origin, false).is_empty());
    let origin_late = good.replace("require_allowed_ws_origin(&state, &headers)?;\n", "")
        + "require_allowed_ws_origin(&state, &headers)?;\n";
    assert_eq!(audit_stream_handler("ws_x", &origin_late, true).len(), 1);

    let query_token = good.replace(
        "extract_streaming_token(&headers,\n    &q.token)",
        "q.token.as_deref()",
    );
    let problems = audit_stream_handler("ws_x", &query_token, true);
    assert!(
        problems.iter().any(|p| p.contains("reads a token field")),
        "{problems:?}"
    );
    let raw = good.replace("ws.on_upgrade", "let _ = req.uri().query(); ws.on_upgrade");
    assert_eq!(audit_stream_handler("ws_x", &raw, true).len(), 1);

    // the destructuring form of the query struct has no `.token`
    let destructured = good.replace(
        "extract_streaming_token(&headers,\n    &q.token)",
        "q_token_from(Query(StreamingTokenQuery { token }))",
    );
    let problems = audit_stream_handler("ws_x", &destructured, true);
    assert!(
        problems.iter().any(|p| p.contains("destructures")),
        "{problems:?}"
    );

    // a TRAILING comment or a block comment is no code either (limits of the old scanner)
    let trailing = no_watchdog.replace("serve(s)", "serve(s) // run_ws_with_session_watchdog(");
    assert_eq!(audit_stream_handler("ws_x", &trailing, true).len(), 1);
    let block = no_watchdog.replace(
        "serve(s)",
        "serve(s) /* run_ws_with_session_watchdog(\n a, b) */",
    );
    assert_eq!(audit_stream_handler("ws_x", &block, true).len(), 1);
    // ... and a token read that only a trailing or block comment mentions is no violation
    let commented_token = good.replace(
        "ws.on_upgrade",
        "/* q.token.as_deref() */ ws.on_upgrade // q.token\n",
    );
    assert_eq!(
        audit_stream_handler("ws_x", &commented_token, true),
        Vec::<String>::new()
    );
}

#[test]
fn the_comment_stripper_keeps_code_and_strings_and_drops_every_kind_of_comment() {
    let src = "let a = 1; // trailing .token\n\
               /// doc .token\n\
               let url = \"http://example.test/x\"; // gone\n\
               /* block .token /* nested .token */ still block */ let b = 2;\n\
               let c = '\"'; let d = '\\''; let e: &'static str = r#\"raw // kept \" .token\"#;\n\
               let f = \"escaped \\\" // kept\"; let r = 3; for_r(r);\n";
    let code = code_of(src);
    assert!(!code.contains("trailing"), "{code}");
    assert!(!code.contains("doc .token"), "{code}");
    assert!(!code.contains("gone"), "{code}");
    assert!(!code.contains("block"), "{code}");
    assert!(!code.contains("nested"), "{code}");
    // strings and code survive
    assert!(code.contains("\"http://example.test/x\""), "{code}");
    assert!(code.contains("let b = 2;"), "{code}");
    assert!(code.contains("'\"'"), "{code}");
    assert!(code.contains("'\\''"), "{code}");
    assert!(code.contains("&'static str"), "{code}");
    assert!(code.contains("r#\"raw // kept \" .token\"#"), "{code}");
    assert!(code.contains("\"escaped \\\" // kept\""), "{code}");
    assert!(code.contains("let r = 3; for_r(r);"), "{code}");
    // the number of lines is kept (a block comment keeps its newlines)
    assert_eq!(code.lines().count(), src.lines().count());
}

#[test]
fn the_streaming_token_reader_takes_the_header_or_the_cookie_and_never_the_query() {
    let query = Some("query-token".to_string());
    let mut none = HeaderMap::new();
    assert_eq!(extract_streaming_token(&none, &query), None);
    assert_eq!(extract_streaming_token(&none, &None), None);

    none.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer header-token"),
    );
    assert_eq!(extract_streaming_token(&none, &query), Some("header-token"));

    let mut cookie = HeaderMap::new();
    cookie.insert(
        header::COOKIE,
        HeaderValue::from_static("a=1; auth_token=cookie-token; b=2"),
    );
    assert_eq!(
        extract_streaming_token(&cookie, &query),
        Some("cookie-token")
    );

    // another scheme, a different cookie of a similar name and an empty cookie are no credential
    let mut other = HeaderMap::new();
    other.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Basic query-token"),
    );
    other.insert(
        header::COOKIE,
        HeaderValue::from_static("xauth_token=query-token; auth_token_x=query-token; auth_token="),
    );
    assert_eq!(extract_streaming_token(&other, &query), None);
}

// ---- H: forged tokens are never an administrator --------------------------------------

fn segments(token: &str) -> [String; 3] {
    let mut parts = token.split('.').map(str::to_string);
    [
        parts.next().expect("header"),
        parts.next().expect("payload"),
        parts.next().expect("signature"),
    ]
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn header_with(alg: &str) -> String {
    b64(
        serde_json::json!({ "alg": alg, "typ": "JWT", "kid": PRIMARY_KID })
            .to_string()
            .as_bytes(),
    )
}

async fn verdict_of(stub: &OidcStub, token: &str) -> AdminVerdict {
    // a cold cache each time, as in auth_admin_sync_tests
    verify_admin_role(&stub.rig(), token).await
}

#[tokio::test]
async fn a_genuine_admin_token_is_admin_the_control_of_the_forgeries() {
    let stub = OidcStub::start().await;
    let genuine = stub.mint(&TokenSpec::user("qa22@vezha.test").admin());
    assert_eq!(verdict_of(&stub, &genuine).await, AdminVerdict::Admin);
    // and a genuine token of a user without the role is a decision against
    let plain = stub.mint(&TokenSpec::user("qa22@vezha.test"));
    assert_eq!(verdict_of(&stub, &plain).await, AdminVerdict::NotAdmin);
}

#[tokio::test]
async fn alg_none_in_every_spelling_is_not_an_administrator() {
    let stub = OidcStub::start().await;
    let [_, payload, signature] = segments(&stub.mint(&TokenSpec::user("qa22@vezha.test").admin()));
    for alg in ["none", "None", "NONE", "nOnE", "", " none", "none "] {
        let head = header_with(alg);
        for (what, sig) in [
            ("empty signature", ""),
            ("the genuine signature", &signature),
        ] {
            let forged = format!("{head}.{payload}.{sig}");
            let verdict = verdict_of(&stub, &forged).await;
            assert!(!verdict.is_admin(), "alg {alg:?} with {what}: {verdict:?}");
            assert_eq!(
                verdict,
                AdminVerdict::NotAdmin,
                "alg {alg:?} with {what}: a failed authentication is a decision against"
            );
        }
    }
}

#[tokio::test]
async fn a_header_whose_algorithm_was_swapped_is_not_an_administrator() {
    let stub = OidcStub::start().await;
    let [_, payload, signature] = segments(&stub.mint(&TokenSpec::user("qa22@vezha.test").admin()));
    for alg in [
        "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "EdDSA", "HS256", "HS384",
        "HS512", "rs256", "Rs256",
    ] {
        let forged = format!("{}.{payload}.{signature}", header_with(alg));
        assert_eq!(
            verdict_of(&stub, &forged).await,
            AdminVerdict::NotAdmin,
            "alg {alg}"
        );
    }
}

/// The classic algorithm-confusion probe, for real: an `HS256/384/512` token that carries the
/// administrator's claims and the PUBLISHED kid, signed with the public key material of the
/// published RSA key as the HMAC secret (the modulus text, its decoded bytes) and with an
/// arbitrary secret. The pinned algorithm (`RS256`) must refuse all of them. The header-only
/// swap above keeps the genuine RSA signature; this one is a signature an attacker can make.
/// (`auth_admin_sync_tests` carries the same probe with an arbitrary secret through the stub's
/// `mint_hs256_confusion`; it is repeated here as the control of the new ones.)
#[tokio::test]
async fn an_hs_token_signed_with_the_public_key_material_is_not_an_administrator() {
    let stub = OidcStub::start().await;
    let genuine = stub.mint(&TokenSpec::user("qa22@vezha.test").admin());
    let [_, payload, _] = segments(&genuine);
    let claims: serde_json::Value = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .expect("payload is base64url"),
    )
    .expect("payload is json");
    let modulus = PRIMARY.public_modulus();
    let modulus_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(modulus)
        .expect("the modulus is base64url");
    let secrets: [(&str, Vec<u8>); 3] = [
        ("the modulus text", modulus.as_bytes().to_vec()),
        ("the modulus bytes", modulus_bytes),
        ("an arbitrary secret", b"attacker".to_vec()),
    ];
    let mut probes = 0;
    for algorithm in [
        jsonwebtoken::Algorithm::HS256,
        jsonwebtoken::Algorithm::HS384,
        jsonwebtoken::Algorithm::HS512,
    ] {
        for (what, secret) in &secrets {
            let mut header = jsonwebtoken::Header::new(algorithm);
            header.kid = Some(PRIMARY_KID.to_string());
            let forged = jsonwebtoken::encode(
                &header,
                &claims,
                &jsonwebtoken::EncodingKey::from_secret(secret).expect("an HMAC key"),
            )
            .expect("a token signed with a shared secret");
            // the claims are the administrator's: the probe is a forgery, not a plain user
            assert!(forged.split('.').count() == 3 && forged != genuine);
            assert_eq!(
                verdict_of(&stub, &forged).await,
                AdminVerdict::NotAdmin,
                "{algorithm:?} signed with {what}"
            );
            probes += 1;
        }
    }
    assert_eq!(probes, 9);
    // the stub's own probe (the one `auth_admin_sync_tests` runs)
    assert_eq!(
        verdict_of(&stub, &stub.mint_hs256_confusion("qa22@vezha.test")).await,
        AdminVerdict::NotAdmin
    );
    // control: the genuine token of the same claims is an administrator
    assert_eq!(verdict_of(&stub, &genuine).await, AdminVerdict::Admin);
}

#[tokio::test]
async fn a_payload_swapped_under_a_valid_signature_or_a_damaged_signature_is_not_an_administrator()
{
    let stub = OidcStub::start().await;
    let admin = segments(&stub.mint(&TokenSpec::user("qa22@vezha.test").admin()));
    let plain = segments(&stub.mint(&TokenSpec::user("qa22@vezha.test")));
    // the signature of an ordinary user's token under the administrator's claims
    let swapped = format!("{}.{}.{}", plain[0], admin[1], plain[2]);
    assert_eq!(verdict_of(&stub, &swapped).await, AdminVerdict::NotAdmin);
    // the administrator's own token with its signature stripped, cut, flipped, doubled
    let mut flipped = admin[2].clone().into_bytes();
    flipped[10] = if flipped[10] == b'A' { b'B' } else { b'A' };
    let flipped = String::from_utf8(flipped).expect("ascii");
    for (what, sig) in [
        ("stripped", String::new()),
        ("cut", admin[2][..admin[2].len() / 2].to_string()),
        ("one character changed", flipped),
        ("doubled", format!("{0}{0}", admin[2])),
        ("not base64", "!!!!".to_string()),
    ] {
        let forged = format!("{}.{}.{sig}", admin[0], admin[1]);
        assert_eq!(
            verdict_of(&stub, &forged).await,
            AdminVerdict::NotAdmin,
            "{what}"
        );
    }
    // two segments, four segments, nothing but dots
    for what in [
        format!("{}.{}", admin[0], admin[1]),
        format!("{}.{}.{}.x", admin[0], admin[1], admin[2]),
        "..".to_string(),
        ".".to_string(),
    ] {
        assert_eq!(
            verdict_of(&stub, &what).await,
            AdminVerdict::NotAdmin,
            "{what}"
        );
    }
}

#[tokio::test]
async fn a_hostile_kid_is_not_an_administrator_and_does_not_break_the_verifier() {
    let stub = OidcStub::start().await;
    let [_, payload, signature] = segments(&stub.mint(&TokenSpec::user("qa22@vezha.test").admin()));
    let long = "k".repeat(100_000);
    let upper = PRIMARY_KID.to_uppercase();
    let padded = format!("{PRIMARY_KID} ");
    let kids = [
        serde_json::json!("../../etc/passwd"),
        serde_json::json!(""),
        serde_json::json!(long),
        serde_json::json!("\u{0}"),
        serde_json::json!(upper),
        serde_json::json!(padded),
        serde_json::json!(1),
        serde_json::json!(null),
        serde_json::json!(["vezha-test-key-1"]),
        serde_json::json!({"kid": "vezha-test-key-1"}),
    ];
    // ONE verifier (one key cache, one unknown-kid budget) for every hostile kid, three rounds:
    // the string kids that reach the key lookup are more than the budget of forced refetches
    // (`JWKS_UNKNOWN_KID_BURST`), so the budget is exercised, not skipped by a cold cache each time
    let oidc = stub.rig();
    for round in 0..3 {
        for kid in &kids {
            let head = b64(
                serde_json::json!({ "alg": "RS256", "typ": "JWT", "kid": kid })
                    .to_string()
                    .as_bytes(),
            );
            let forged = format!("{head}.{payload}.{signature}");
            let shown: String = kid.to_string().chars().take(40).collect();
            let verdict = verify_admin_role(&oidc, &forged).await;
            // NotAdmin while the key set is asked; Unknown (not elevated) once the budget of
            // forced refetches of the window is used up: never Admin, in any round
            assert!(
                matches!(verdict, AdminVerdict::NotAdmin | AdminVerdict::Unknown),
                "round {round}, kid {shown}: {verdict:?}"
            );
        }
    }
    // the key set was asked once to fill the cache and at most BURST more times for unknown
    // kids: a flood of made-up kids is not a flood of requests to the identity provider
    assert_eq!(
        stub.jwks_hits(),
        1 + vezha_adapter_keycloak::JWKS_UNKNOWN_KID_BURST as usize,
        "the cold fetch plus exactly the budget of forced refetches (18 string-kid attempts)"
    );
    // and the verifier is not broken by it: a genuine token (its kid is in the cache) is still
    // an administrator, a genuine token of an ordinary user still is not
    let genuine = stub.mint(&TokenSpec::user("qa22@vezha.test").admin());
    assert_eq!(
        verify_admin_role(&oidc, &genuine).await,
        AdminVerdict::Admin,
        "after the flood of hostile kids"
    );
    let plain = stub.mint(&TokenSpec::user("qa22@vezha.test"));
    assert_eq!(
        verify_admin_role(&oidc, &plain).await,
        AdminVerdict::NotAdmin
    );
}

// ---- F: the body of a refused identity provider answer is never logged ----------------

/// A text no log line has a reason to contain: the body the identity provider sends with its
/// refusal, which can echo a secret, a token or the password just sent.
const CANARY: &str = "CANARY-body-0b7e4c1a-secret-echo";

/// Every level, TRACE included (not only warnings): a body logged at debug or trace is a leak
/// too, and the status of a call is checked on the line of THAT call.
fn capture_everything() -> (
    crate::auth_db_outage_tests::LogBuffer,
    tracing::subscriber::DefaultGuard,
) {
    let buffer = crate::auth_db_outage_tests::LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buffer.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .finish();
    (buffer, tracing::subscriber::set_default(subscriber))
}

fn assert_status_logged_and_body_never(log: &str, line: &str, call: &str) {
    let named: Vec<&str> = log.lines().filter(|l| l.contains(line)).collect();
    assert!(!named.is_empty(), "{call}: the log names the call: {log}");
    assert!(
        named.iter().any(|l| l.contains("status=500")),
        "{call}: the log line of the call carries the literal `status=500`: {named:?}"
    );
    assert!(
        !log.contains(CANARY),
        "{call}: the body reached the log: {log}"
    );
    assert!(
        !log.contains("stub_admin_failure"),
        "{call}: the body reached the log: {log}"
    );
}

#[tokio::test]
async fn a_refused_identity_provider_answer_is_logged_by_status_and_never_by_body() {
    let (log, _guard) = capture_everything();
    let stub = OidcStub::start().await;
    let oidc = stub.rig();

    // the admin API: the token request goes through the adapter's checked exchange
    stub.set_admin_mode(AdminMode::TokenStatus(500));
    let refused = get_keycloak_admin_token(&oidc).await;
    assert!(refused.is_err());
    assert_status_logged_and_body_never(
        &log.text(),
        "Keycloak admin token request failed",
        "the admin token",
    );

    // the userinfo call of every authenticated request
    stub.set_userinfo_mode(UserinfoMode::Fixed {
        status: 500,
        body: r#"{"error":"CANARY-body-0b7e4c1a-secret-echo"}"#,
    });
    let refused = fetch_oidc_profile(&oidc, "any-token").await;
    assert!(refused.is_err());
    assert_status_logged_and_body_never(
        &log.text(),
        "OIDC userinfo endpoint returned non-success",
        "userinfo",
    );

    // the token endpoint of the login and the refresh
    stub.set_token_mode(TokenMode::Fixed {
        status: 500,
        body: format!(r#"{{"error":"{CANARY}"}}"#),
    });
    let mut form = vec![
        ("grant_type".to_string(), "password".to_string()),
        ("username".to_string(), "a@vezha.test".to_string()),
        ("password".to_string(), "hunter2-not-logged".to_string()),
    ];
    let refused = exchange_oidc_token(&oidc, &mut form, "invalid credentials").await;
    assert!(refused.is_err());
    let text = log.text();
    assert_status_logged_and_body_never(
        &text,
        "OIDC token endpoint returned non-success",
        "the token endpoint",
    );
    assert!(
        !text.contains("hunter2-not-logged"),
        "the password is in the log: {text}"
    );
}
