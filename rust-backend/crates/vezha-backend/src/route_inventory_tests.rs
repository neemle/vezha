//! Route-inventory guard for the business-api router (VEZHA-40).
//!
//! axum 0.8 cannot list the routes of a built `Router`, so this test reads
//! the router-assembly source text between the two stable markers
//!
//!   start: `let mut app = Router::new()`
//!   end:   the first `.with_state(state)` after it
//!
//! and records, in textual order, every `.route(path, method(handler)...)`,
//! the `.fallback(..)`, every `.layer(..)`, the `if expose_swagger` guard and
//! `.with_state(..)`. Layer and route order are behaviour in axum, so the
//! ordered list is the guard: moving the assembly into another function
//! (as long as the text moves verbatim) leaves the inventory identical,
//! while adding, removing, renaming or re-ordering anything changes it.
//!
//! It proves the SET and ORDER of registrations did not change; it does not
//! prove runtime behaviour (that is the job of the characterization suites).
//!
//! To accept an intentional change, regenerate the snapshot:
//!   VEZHA_UPDATE_SNAPSHOT=1 cargo test route_inventory

const SOURCE: &str = include_str!("main.rs");
const SNAPSHOT_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src/route_inventory.snap");
const SNAPSHOT: &str = include_str!("route_inventory.snap");

const START_MARKER: &str = "let mut app = Router::new()";
const END_MARKER: &str = ".with_state(state)";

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
                    depth -= 1;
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

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// `get(handler).post(handler2)` -> `get:handler,post:handler2`
fn method_handlers(args: &str) -> String {
    let mut out = Vec::new();
    for method in ["get", "post", "put", "delete", "patch", "any"] {
        let mut from = 0;
        while let Some(pos) = args[from..].find(&format!("{method}(")) {
            let abs = from + pos;
            // must be a whole word: previous char is not an identifier char
            let prev_ok = abs == 0
                || !args.as_bytes()[abs - 1].is_ascii_alphanumeric()
                    && args.as_bytes()[abs - 1] != b'_';
            let open = abs + method.len();
            if let (true, Some(close)) = (prev_ok, matching_paren(args, open)) {
                let handler = collapse_ws(&args[open + 1..close - 1]);
                out.push((abs, format!("{method}:{handler}")));
                from = close;
            } else {
                from = abs + method.len();
            }
        }
    }
    out.sort_by_key(|(pos, _)| *pos);
    out.into_iter()
        .map(|(_, s)| s)
        .collect::<Vec<_>>()
        .join(",")
}

fn router_region() -> &'static str {
    let start = SOURCE
        .find(START_MARKER)
        .expect("router start marker not found in main.rs");
    let rest = &SOURCE[start..];
    let end = rest
        .find(END_MARKER)
        .expect("router end marker not found in main.rs")
        + END_MARKER.len();
    &rest[..end]
}

/// Registration forms recorded as `label <collapsed arguments>`. `.route(` is
/// handled separately (path + method handlers). Anything that can add, wrap,
/// mount or re-state a route belongs here, otherwise a change using it would
/// pass the guard unnoticed (found by the independent QA of VEZHA-40).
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

fn inventory() -> String {
    inventory_of(router_region())
}

fn inventory_of(region: &str) -> String {
    let mut lines = Vec::new();
    let mut i = 0;
    while i < region.len() {
        let tail = &region[i..];
        if let Some(rest) = tail.strip_prefix(".route(") {
            let open = i + ".route".len();
            let close = matching_paren(region, open).expect("unbalanced .route(");
            let inner = &region[open + 1..close - 1];
            let _ = rest;
            // path = first string literal
            let q1 = inner.find('"').expect("route without path literal");
            let q2 = q1
                + 1
                + inner[q1 + 1..]
                    .find('"')
                    .expect("unterminated path literal");
            let path = &inner[q1 + 1..q2];
            let handlers = method_handlers(&inner[q2 + 1..]);
            lines.push(format!("route {path} => {handlers}"));
            i = close;
        } else if let Some((prefix, label)) = CALL_FORMS.iter().find(|(p, _)| tail.starts_with(p)) {
            let open = i + prefix.len() - 1;
            let close = matching_paren(region, open).expect("unbalanced call");
            lines.push(format!(
                "{label} {}",
                collapse_ws(&region[open + 1..close - 1])
            ));
            i = close;
        } else if tail.starts_with("if ") {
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
    if std::env::var("VEZHA_UPDATE_SNAPSHOT").is_ok() {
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
    // reviewer could slip into the router must change the inventory.
    let base = r#"let mut app = Router::new()
        .route("/a", get(a))
        .fallback(spa);
    if expose_swagger { app = app.route("/s", get(s)); }
    let app = app.layer(guard).with_state(state)"#;
    let reference = inventory_of(base);
    let variants = [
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
    ];
    for (name, src) in variants {
        assert_ne!(
            inventory_of(&src),
            reference,
            "mutation not detected: {name}"
        );
    }
    // ...and re-formatting alone must NOT change it.
    let reformatted = base.replace(
        ".route(\"/a\", get(a))",
        ".route(\n    \"/a\",\n    get(a),\n)",
    );
    assert_eq!(inventory_of(&reformatted), reference);
}

#[test]
fn inventory_extractor_sees_the_known_shape() {
    // Guards the extractor itself: if the markers or the parsing break, the
    // snapshot test could pass vacuously on an empty inventory.
    let inv = inventory();
    let routes = inv.lines().filter(|l| l.starts_with("route ")).count();
    assert!(routes >= 100, "expected >= 100 routes, found {routes}");
    assert!(inv.contains("route /healthz => get:healthz"));
    assert!(inv.contains("fallback spa_fallback"));
    assert!(inv.contains("layer axum::middleware::from_fn(csrf_guard)"));
    assert!(inv.contains("cond expose_swagger"));
    assert!(inv.lines().last().unwrap().starts_with("with_state"));
}
