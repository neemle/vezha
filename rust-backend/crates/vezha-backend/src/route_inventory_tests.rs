//! Route-inventory guard for the business-api router (VEZHA-40).
//!
//! TRANSITIONAL SCAFFOLDING. It exists so that the first refactoring step
//! (extracting `build_router`) can be proven to have changed nothing, and to
//! stay a cheap tripwire until real-router characterization tests exist
//! (VEZHA-44 and the suites after it). When the routes migrate into per-domain
//! modules (VEZHA-30/37) delete or rewrite this file instead of extending it.
//!
//! axum 0.8 cannot list the routes of a built `Router`, so this test reads
//! the router-assembly source text between the two markers
//!
//!   start: `let mut app = Router::new()`
//!   end:   the first `.with_state(state)` after it
//!
//! (comments ignored) and records, in textual order, every
//! `.route(path, handlers)`, the fallback, every `.layer / .route_layer /
//! .nest / .merge / ...` call, every `if` condition and `.with_state(..)`.
//! Layer and route order are behaviour in axum, so the ordered list is the
//! guard: moving the assembly into another function with the text moved
//! verbatim leaves the inventory identical, while adding, removing, renaming
//! or re-ordering anything changes it. Re-formatting (whitespace, trailing
//! commas, comments) does not.
//!
//! It proves the SET and ORDER of registrations did not change; it does not
//! prove runtime behaviour (that is the job of the characterization suites).
//!
//! If `build_router` moves to another file, point `SOURCE` at that file (and
//! adjust the markers if the text changed) - the tests fail loudly, on purpose.
//! To accept an intentional change, regenerate the snapshot:
//!   VEZHA_UPDATE_SNAPSHOT=1 cargo test route_inventory

const SOURCE: &str = crate::source_corpus::MAIN;
const SNAPSHOT_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src/route_inventory.snap");
const SNAPSHOT: &str = include_str!("route_inventory.snap");

const START_MARKER: &str = "let mut app = Router::new()";
const END_MARKER: &str = ".with_state(state)";

/// Sanity floor so a broken extractor cannot "pass" on an almost-empty
/// inventory. Lower it deliberately if routes legitimately leave this function.
const MIN_EXPECTED_ROUTES: usize = 100;

/// Index just past the `)` that closes the `(` at `open_idx`, skipping
/// string literals so parentheses inside them do not count.
fn matching_paren(s: &str, open_idx: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut i = open_idx;
    let mut in_str = false;
    while i < bytes.len() {
        let c = bytes[i];
        if in_str {
            if c == b'\\' {
                i += 1;
            } else if c == b'"' {
                in_str = false;
            }
        } else {
            match c {
                b'"' => in_str = true,
                b'(' => depth += 1,
                b')' => {
                    depth = depth.checked_sub(1)?;
                    if depth == 0 {
                        return Some(i + 1);
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

/// Remove `// ...` comments (outside string literals) so commented-out code
/// is not scanned as code and comment text cannot add or hide a registration.
fn strip_line_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut in_str = false;
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if in_str {
            out.push(c as char);
            if c == b'\\' && i + 1 < bytes.len() {
                i += 1;
                out.push(bytes[i] as char);
            } else if c == b'"' {
                in_str = false;
            }
        } else if c == b'"' {
            in_str = true;
            out.push('"');
        } else if c == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        } else {
            out.push(c as char);
        }
        i += 1;
    }
    out
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Arguments of a call, whitespace-collapsed and without a trailing comma
/// (rustfmt adds/removes it when it re-flows a multi-line call).
fn normalize_args(s: &str) -> String {
    collapse_ws(s).trim_end_matches(',').trim_end().to_string()
}

fn no_ws(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

/// `get(handler).post(handler2)` -> `get:handler,post:handler2`. Anything in
/// the route arguments that is NOT a plain chain of those methods (an extra
/// `.layer(..)`, `.head(..)`, `.on(..)`, ...) is returned verbatim as `RAW: ..`
/// so it can never be silently ignored.
fn route_handlers(args: &str) -> String {
    let mut found: Vec<(usize, String, String)> = Vec::new();
    for method in ["get", "post", "put", "delete", "patch", "any"] {
        let mut from = 0;
        while let Some(pos) = args[from..].find(&format!("{method}(")) {
            let abs = from + pos;
            // whole word: the previous char is not an identifier char
            let prev = abs.checked_sub(1).map(|p| args.as_bytes()[p]);
            let prev_ok = prev.is_none_or(|b| !b.is_ascii_alphanumeric() && b != b'_');
            let open = abs + method.len();
            match (prev_ok, matching_paren(args, open)) {
                (true, Some(close)) => {
                    let handler = normalize_args(&args[open + 1..close - 1]);
                    found.push((abs, method.to_string(), handler));
                    from = close;
                }
                _ => from = abs + method.len(),
            }
        }
    }
    found.sort_by_key(|(pos, _, _)| *pos);
    let summary = found
        .iter()
        .map(|(_, m, h)| format!("{m}:{h}"))
        .collect::<Vec<_>>()
        .join(",");
    let rebuilt = found
        .iter()
        .map(|(_, m, h)| format!("{m}({})", no_ws(h)))
        .collect::<Vec<_>>()
        .join(".");
    let original = no_ws(args)
        .trim_start_matches(',')
        .trim_end_matches(',')
        .to_string();
    if !found.is_empty() && original == rebuilt {
        summary
    } else {
        format!(
            "RAW: {}",
            normalize_args(args.trim_start_matches([' ', ',', '\n', '\r', '\t']))
        )
    }
}

fn router_region() -> String {
    let start = SOURCE.find(START_MARKER).unwrap_or_else(|| {
        panic!(
            "router start marker `{START_MARKER}` not found in main.rs - if the router assembly \
             moved or was re-typed, update SOURCE / the markers in route_inventory_tests.rs"
        )
    });
    let rest = &SOURCE[start..];
    let end = rest.find(END_MARKER).unwrap_or_else(|| {
        panic!(
            "router end marker `{END_MARKER}` not found after the start marker - update the \
             markers in route_inventory_tests.rs"
        )
    }) + END_MARKER.len();
    strip_line_comments(&rest[..end])
}

/// Registration forms recorded as `label <normalised arguments>`. `.route(` is
/// handled separately (path + handlers). Anything that can add, wrap, mount or
/// re-state a route belongs here, otherwise a change using it would pass the
/// guard unnoticed.
const CALL_FORMS: &[(&str, &str)] = &[
    (".fallback(", "fallback"),
    (".fallback_service(", "fallback_service"),
    (".layer(", "layer"),
    (".route_layer(", "route_layer"),
    (".route_service(", "route_service"),
    (".nest(", "nest"),
    (".nest_service(", "nest_service"),
    (".merge(", "merge"),
    (".with_state(", "with_state"),
];

/// `pub(crate)`: the characterization suites (VEZHA-44) read the route list
/// from here so a new route cannot escape their coverage guard.
pub(crate) fn inventory() -> String {
    inventory_of(&router_region())
}

fn inventory_of(region: &str) -> String {
    let region = strip_line_comments(region);
    let region = region.as_str();
    let mut lines = Vec::new();
    let mut i = 0;
    while i < region.len() {
        let tail = &region[i..];
        if tail.starts_with(".route(") {
            let open = i + ".route".len();
            let close = matching_paren(region, open).expect("unbalanced .route(");
            let inner = &region[open + 1..close - 1];
            // path = first string literal
            let q1 = inner.find('"').expect("route without a path literal");
            let q2 = q1
                + 1
                + inner[q1 + 1..]
                    .find('"')
                    .expect("unterminated route path literal");
            let path = &inner[q1 + 1..q2];
            lines.push(format!(
                "route {path} => {}",
                route_handlers(&inner[q2 + 1..])
            ));
            i = close;
        } else if let Some((prefix, label)) = CALL_FORMS.iter().find(|(p, _)| tail.starts_with(p)) {
            let open = i + prefix.len() - 1;
            let close = matching_paren(region, open).expect("unbalanced call");
            lines.push(format!(
                "{label} {}",
                normalize_args(&region[open + 1..close - 1])
            ));
            i = close;
        } else if tail.starts_with("if ")
            && i.checked_sub(1)
                .map(|p| region.as_bytes()[p])
                .is_none_or(|b| !b.is_ascii_alphanumeric() && b != b'_')
        {
            // The WHOLE condition is recorded, so `if expose_swagger || true`
            // is a different inventory from `if expose_swagger`.
            let end = tail.find('{').unwrap_or(tail.len());
            lines.push(format!("cond {}", collapse_ws(&tail[3..end])));
            i += end;
        } else {
            // advance one UTF-8 character
            i += tail.chars().next().map(|c| c.len_utf8()).unwrap_or(1);
        }
    }
    lines.join("\n")
}

#[test]
fn route_inventory_is_unchanged() {
    let actual = inventory();
    // Only an explicit `=1` rewrites the snapshot; a stray or empty variable
    // must never make the guard pass.
    if std::env::var("VEZHA_UPDATE_SNAPSHOT").as_deref() == Ok("1") {
        std::fs::write(SNAPSHOT_PATH, format!("{actual}\n")).expect("write snapshot");
        return;
    }
    // Git may check the snapshot out with CRLF on Windows; compare LF-normalised.
    assert_eq!(
        actual.trim(),
        SNAPSHOT.replace("\r\n", "\n").trim(),
        "the router's route/layer inventory changed; if intentional run \
         `VEZHA_UPDATE_SNAPSHOT=1 cargo test route_inventory` and review the diff"
    );
}

#[test]
fn extractor_records_every_registration_form() {
    // Mutation tests of the extractor on a synthetic region: each change a
    // reviewer could slip into the router must change the inventory, and
    // formatting-only changes must not.
    let base = r#"let mut app = Router::new()
        .route("/a", get(a))
        .fallback(spa);
    if expose_swagger { app = app.route("/s", get(s)); }
    let app = app.layer(guard).with_state(state)"#;
    let reference = inventory_of(base);
    let must_change = [
        (
            "extra route_layer",
            base.replace(".fallback(spa)", ".route_layer(rl).fallback(spa)"),
        ),
        (
            "extra merge",
            base.replace(".fallback(spa)", ".merge(Router::new()).fallback(spa)"),
        ),
        (
            "extra nest",
            base.replace(
                ".fallback(spa)",
                ".nest(\"/x\", Router::new()).fallback(spa)",
            ),
        ),
        (
            "swagger condition widened",
            base.replace("if expose_swagger {", "if expose_swagger || true {"),
        ),
        ("handler renamed", base.replace("get(a)", "get(b)")),
        ("method changed", base.replace("get(a)", "post(a)")),
        ("layer removed", base.replace(".layer(guard)", "")),
        ("route dropped", base.replace(".route(\"/a\", get(a))", "")),
        (
            "layer chained after a handler",
            base.replace("get(a)", "get(a).layer(x)"),
        ),
        (
            "unlisted method added",
            base.replace("get(a)", "get(a).head(a)"),
        ),
        (
            "second route added",
            base.replace(".fallback(spa)", ".route(\"/z\", get(z)).fallback(spa)"),
        ),
    ];
    for (name, src) in must_change {
        assert_ne!(
            inventory_of(&src),
            reference,
            "mutation not detected: {name}"
        );
    }
    let must_not_change = [
        (
            "route reflowed with trailing comma",
            base.replace(
                ".route(\"/a\", get(a))",
                ".route(\n    \"/a\",\n    get(a),\n)",
            ),
        ),
        (
            "layer reflowed with trailing comma",
            base.replace(".layer(guard)", ".layer(\n    guard,\n)"),
        ),
        (
            "commented-out route added",
            base.replace(
                ".fallback(spa)",
                "// .route(\"/gone\", get(gone))\n        .fallback(spa)",
            ),
        ),
        (
            "comment mentioning if added",
            base.replace(
                ".fallback(spa)",
                "// remove if not needed\n        .fallback(spa)",
            ),
        ),
    ];
    for (name, src) in must_not_change {
        assert_eq!(
            inventory_of(&src),
            reference,
            "formatting-only change altered the inventory: {name}"
        );
    }
}

#[test]
fn inventory_extractor_sees_the_known_shape() {
    // Guards the extractor itself: if the markers or the parsing break, the
    // snapshot test could pass vacuously on an empty inventory.
    let inv = inventory();
    let routes = inv.lines().filter(|l| l.starts_with("route ")).count();
    assert!(
        routes >= MIN_EXPECTED_ROUTES,
        "expected at least {MIN_EXPECTED_ROUTES} routes, found {routes} - if routes legitimately \
         left this function, lower MIN_EXPECTED_ROUTES on purpose"
    );
    assert!(inv.contains("route /healthz => get:healthz"));
    assert!(inv.contains("fallback spa_fallback"));
    assert!(inv.contains("layer axum::middleware::from_fn(csrf_guard)"));
    assert!(inv.contains("cond expose_swagger"));
    assert!(inv.lines().last().unwrap().starts_with("with_state"));
    assert!(
        !inv.contains("RAW:"),
        "a route uses a form the extractor cannot summarise: {inv}"
    );
}

// ---------------------------------------------------------------------------
// The auxiliary-mode router (VEZHA-64 (10))
// ---------------------------------------------------------------------------

/// The registrations of `build_aux_router` (the router of the six auxiliary modes), read from
/// the source with the same extractor as the business router.
fn aux_inventory() -> String {
    const END: &str = ".with_state(aux_state)";
    let start = SOURCE
        .find("fn build_aux_router(")
        .expect("build_aux_router in main.rs");
    let rest = &SOURCE[start..];
    let begin = rest
        .find("Router::new()")
        .expect("Router::new() in the aux router");
    let end = rest.find(END).expect("with_state") + END.len();
    inventory_of(&rest[begin..end])
}

#[test]
fn aux_router_inventory_is_pinned() {
    assert_eq!(
        aux_inventory(),
        [
            "route /healthz => get:healthz",
            "route /api/health => get:healthz",
            "route /readyz => get:aux_mode_readyz",
            "route /metrics => get:metrics_empty",
            "route / => get:aux_mode_info",
            "with_state aux_state",
        ]
        .join("\n"),
        "the auxiliary router changed; it has no authentication layer, so a new route here is open \
         to whoever reaches the port (the production stack publishes none)"
    );
}

/// What the aux router answers, request by request (no authentication, no fallback, no layer:
/// an unknown path is the framework's empty 404, a wrong method its empty 405).
#[tokio::test]
async fn aux_router_answers_what_it_is_pinned_to() {
    use crate::{AuxModeCheck, AuxModeState, build_aux_router};
    use axum::body::{Body, to_bytes};
    use axum::http::{Method, Request, StatusCode};
    use std::sync::Arc;
    use tower::ServiceExt;

    let state = Arc::new(AuxModeState {
        mode: "alert-evaluator",
        description: "pinned description",
        startup_checks: vec![AuxModeCheck {
            name: "env:X".into(),
            status: "configured".into(),
        }],
    });
    let send = |method: Method, path: &'static str| {
        let app = build_aux_router(state.clone());
        async move {
            let response = app
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            let allow = response
                .headers()
                .get("allow")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let text = String::from_utf8(
                to_bytes(response.into_body(), usize::MAX)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            (status, allow, text)
        }
    };
    assert_eq!(
        send(Method::GET, "/healthz").await,
        (StatusCode::OK, None, "ok".into())
    );
    assert_eq!(
        send(Method::GET, "/api/health").await,
        (StatusCode::OK, None, "ok".into())
    );
    assert_eq!(
        send(Method::GET, "/readyz").await,
        (StatusCode::OK, None, "ready".into())
    );
    assert_eq!(
        send(Method::GET, "/metrics").await,
        (StatusCode::OK, None, String::new())
    );
    let (status, _, body) = send(Method::GET, "/").await;
    assert_eq!(status, StatusCode::OK);
    let info: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        info,
        serde_json::json!({
            "mode": "alert-evaluator",
            "description": "pinned description",
            "startupChecks": [{"name": "env:X", "status": "configured"}],
        })
    );
    // no fallback: everything else is the framework's empty 404; a wrong method is its 405
    assert_eq!(
        send(Method::GET, "/api/servers").await,
        (StatusCode::NOT_FOUND, None, String::new())
    );
    assert_eq!(
        send(Method::GET, "/swagger").await,
        (StatusCode::NOT_FOUND, None, String::new())
    );
    let (status, allow, _) = send(Method::POST, "/healthz").await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(allow.as_deref(), Some("GET,HEAD"));
}
