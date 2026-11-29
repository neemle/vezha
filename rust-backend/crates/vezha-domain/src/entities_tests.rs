//! VEZHA-34 D5: the SHAPE of the eight entity structs, pinned (rule M1 of the VEZHA-30 plan: field names, order, types and
//! visibility identical to the structs of `vezha-backend/src/app_state.rs` they were moved from; no behaviour change). The
//! assertions are the ones of `vezha-backend/src/entity_shape_tests.rs` of commit 1, written against the OLD definitions and
//! green on them; only the imports and the source they read changed (`entities.rs`, the new home, instead of `app_state.rs`),
//! so the same expectations hold for the move.
//!
//! Two kinds of pin:
//! * a COMPILE-TIME pin: each struct is built with EVERY field written by name (no `..` rest expression, no `Default`), and
//!   each field is read back through a typed `let`, so a renamed, retyped, added or removed field breaks the build;
//! * a SOURCE pin for what a constructor cannot see: the ORDER of the fields and their visibility, compared with the text
//!   of the declaration (the only derive of every entity is `Clone`).

// the typed `let _: (A, B, C, ..) = (..)` of this module ARE the compile-time pin of the field types: a shorter tuple would pin less
#![allow(clippy::type_complexity)]

use crate::datetime::{self, Timestamp};
use crate::entities::{
    AlertRule, Cluster, GeoBlock, GlobalGeoBlock, Incident, NotificationChannel, Server, User,
};
use uuid::Uuid;

/// `(struct, [(field, type)])` in declaration order: the expectation both of the old and of the new home.
const SHAPES: &[(&str, &[(&str, &str)])] = &[
    (
        "User",
        &[
            ("id", "Uuid"),
            ("email", "String"),
            ("password", "String"),
            ("name", "String"),
            ("is_admin", "bool"),
            ("created_at", "Timestamp"),
            ("license_level", "String"),
            ("license_expires_at", "Option<Timestamp>"),
            ("platform_paused", "bool"),
            ("ip_mismatch_policy", "String"),
            ("blocked_at", "Option<Timestamp>"),
            ("deleted_at", "Option<Timestamp>"),
        ],
    ),
    (
        "Cluster",
        &[
            ("id", "Uuid"),
            ("owner_id", "Uuid"),
            ("name", "String"),
            ("offline_threshold_seconds", "i32"),
            ("metric_window_config_json", "Option<String>"),
            ("selected_charts_json", "Option<String>"),
            ("enabled_collectors_json", "Option<String>"),
            ("created_at", "Timestamp"),
        ],
    ),
    (
        "Server",
        &[
            ("id", "Uuid"),
            ("cluster_id", "Uuid"),
            ("name", "String"),
            ("hostname", "Option<String>"),
            ("os", "Option<String>"),
            ("pinned_ip", "Option<String>"),
            ("platform_paused", "bool"),
            ("ingest_mode", "String"),
            ("alias", "Option<String>"),
            ("ip_stick_mode", "bool"),
            ("created_at", "Timestamp"),
            ("agent_version", "Option<String>"),
            ("arch", "Option<String>"),
            ("last_ip", "Option<String>"),
            ("last_seen_at", "Option<Timestamp>"),
            ("has_gui", "Option<bool>"),
        ],
    ),
    (
        "AlertRule",
        &[
            ("id", "Uuid"),
            ("user_id", "Uuid"),
            ("cluster_id", "Uuid"),
            ("metric_key", "String"),
            ("dimension_filter_json", "Option<String>"),
            ("comparator", "String"),
            ("warn_enabled", "bool"),
            ("warn_threshold", "i32"),
            ("crit_enabled", "bool"),
            ("crit_threshold", "i32"),
            ("cooldown_seconds", "i32"),
            ("channels_json", "Option<String>"),
            ("target_user_id", "Option<Uuid>"),
            ("group_id", "Option<Uuid>"),
            ("created_at", "Timestamp"),
        ],
    ),
    (
        "Incident",
        &[
            ("id", "Uuid"),
            ("cluster_id", "Uuid"),
            ("server_id", "Option<Uuid>"),
            ("title", "String"),
            ("incident_type", "String"),
            ("severity", "String"),
            ("is_global", "bool"),
            ("started_at", "Option<Timestamp>"),
            ("ended_at", "Option<Timestamp>"),
            ("metadata_json", "Option<String>"),
            ("acknowledged_at", "Option<Timestamp>"),
            ("acknowledged_by", "Option<Uuid>"),
            ("created_at", "Timestamp"),
        ],
    ),
    (
        "NotificationChannel",
        &[
            ("id", "Uuid"),
            ("user_id", "Uuid"),
            ("channel_type", "String"),
            ("config_json", "String"),
            ("display_name", "Option<String>"),
            ("verified", "bool"),
            ("created_at", "Timestamp"),
        ],
    ),
    (
        "GeoBlock",
        &[
            ("id", "Uuid"),
            ("customer_id", "Uuid"),
            ("level", "String"),
            ("code", "String"),
            ("created_at", "Timestamp"),
        ],
    ),
    (
        "GlobalGeoBlock",
        &[
            ("id", "Uuid"),
            ("level", "String"),
            ("code", "String"),
            ("block_type", "String"),
            ("created_at", "Timestamp"),
        ],
    ),
];

/// The fields of `struct <name> { .. }` in `text`, in order, as `(visibility, field, type)` with the visibility as WRITTEN
/// (`pub`, `pub(crate)` or empty: in commit 1 the old home was `pub(crate)` throughout and these assertions read it as `pub`;
/// the move made it `pub` on purpose, and in the new home a `pub(crate)` field is a change this test refuses). Comments,
/// attributes and blank lines inside the braces are skipped. `None`: no such declaration.
fn declared_fields(text: &str, name: &str) -> Option<Vec<(String, String, String)>> {
    let head = format!("struct {name} {{");
    let start = text.find(&head)?;
    // a declaration, not a mention: the text before `struct` on its line is exactly `pub`
    let line_start = text[..start].rfind('\n').map_or(0, |i| i + 1);
    let prefix = text[line_start..start].trim();
    assert_eq!(prefix, "pub", "{name}: not a `pub struct` declaration");
    let body = &text[start + head.len()..];
    let end = body.find("\n}")?;
    let mut out = Vec::new();
    for raw in body[..end].lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with("//") || line.starts_with("#[") {
            continue;
        }
        let line = line
            .strip_suffix(',')
            .expect("every field ends with a comma");
        let (vis, rest) = if let Some(r) = line.strip_prefix("pub(crate) ") {
            ("pub(crate)", r)
        } else if let Some(r) = line.strip_prefix("pub ") {
            ("pub", r)
        } else {
            ("", line)
        };
        let (field, ty) = rest.split_once(": ").expect("`name: Type`");
        out.push((vis.to_string(), field.to_string(), ty.to_string()));
    }
    Some(out)
}

/// The declaration text the shapes are compared with (in commit 1 it was the backend's `app_state.rs`).
fn declaration_source() -> &'static str {
    include_str!("entities.rs")
}

#[test]
fn every_entity_declares_exactly_the_fields_in_this_order_all_public() {
    let text = declaration_source();
    for (name, shape) in SHAPES {
        let found = declared_fields(text, name).unwrap_or_else(|| panic!("{name} is not declared"));
        let want: Vec<(String, String, String)> = shape
            .iter()
            .map(|(f, t)| ("pub".to_string(), (*f).to_string(), (*t).to_string()))
            .collect();
        assert_eq!(
            found, want,
            "{name}: the field set, the order, the types or the visibility changed"
        );
    }
}

#[test]
fn the_only_derive_of_every_entity_is_clone() {
    let text = declaration_source();
    for (name, _) in SHAPES {
        let head = format!("struct {name} {{");
        let at = text.find(&head).expect("declared");
        // the attribute lines directly above the declaration (doc comments, allows and derives)
        let line_start = text[..at].rfind('\n').map_or(0, |i| i + 1);
        let above: Vec<&str> = text[..line_start]
            .lines()
            .rev()
            .take_while(|l| l.trim_start().starts_with("#[") || l.trim_start().starts_with("//"))
            .filter(|l| l.contains("derive"))
            .collect();
        assert_eq!(
            above,
            vec!["#[derive(Clone)]"],
            "{name}: the derives changed"
        );
    }
}

fn ts(n: i64) -> Timestamp {
    datetime::from_unix(n, 0).expect("a supported instant")
}

fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

#[test]
fn a_user_is_built_from_all_its_fields_and_cloned_whole() {
    let a = User {
        id: id(1),
        email: "a@example.test".into(),
        password: "p".into(),
        name: "A".into(),
        is_admin: true,
        created_at: ts(10),
        license_level: "Total".into(),
        license_expires_at: Some(ts(20)),
        platform_paused: true,
        ip_mismatch_policy: "Block".into(),
        blocked_at: Some(ts(30)),
        deleted_at: Some(ts(40)),
    };
    let b = a.clone();
    let _: (Uuid, &String, &String, &String, bool, Timestamp) = (
        b.id,
        &b.email,
        &b.password,
        &b.name,
        b.is_admin,
        b.created_at,
    );
    let _: (
        &String,
        Option<Timestamp>,
        bool,
        &String,
        Option<Timestamp>,
        Option<Timestamp>,
    ) = (
        &b.license_level,
        b.license_expires_at,
        b.platform_paused,
        &b.ip_mismatch_policy,
        b.blocked_at,
        b.deleted_at,
    );
    assert_eq!(
        (b.id, b.email.as_str(), b.password.as_str(), b.name.as_str()),
        (id(1), "a@example.test", "p", "A")
    );
    assert!(b.is_admin && b.platform_paused);
    assert_eq!(
        (
            b.created_at,
            b.license_expires_at,
            b.blocked_at,
            b.deleted_at
        ),
        (ts(10), Some(ts(20)), Some(ts(30)), Some(ts(40)))
    );
    assert_eq!(
        (b.license_level.as_str(), b.ip_mismatch_policy.as_str()),
        ("Total", "Block")
    );
}

#[test]
fn a_cluster_is_built_from_all_its_fields_and_cloned_whole() {
    let a = Cluster {
        id: id(1),
        owner_id: id(2),
        name: "c".into(),
        offline_threshold_seconds: 90,
        metric_window_config_json: Some("{}".into()),
        selected_charts_json: Some("[]".into()),
        enabled_collectors_json: None,
        created_at: ts(10),
    };
    let b = a.clone();
    let _: (Uuid, Uuid, &String, i32) = (b.id, b.owner_id, &b.name, b.offline_threshold_seconds);
    let _: (&Option<String>, &Option<String>, &Option<String>, Timestamp) = (
        &b.metric_window_config_json,
        &b.selected_charts_json,
        &b.enabled_collectors_json,
        b.created_at,
    );
    assert_eq!(
        (
            b.id,
            b.owner_id,
            b.name.as_str(),
            b.offline_threshold_seconds
        ),
        (id(1), id(2), "c", 90)
    );
    assert_eq!(
        (
            b.metric_window_config_json.as_deref(),
            b.selected_charts_json.as_deref(),
            b.enabled_collectors_json.as_deref(),
            b.created_at
        ),
        (Some("{}"), Some("[]"), None, ts(10))
    );
}

#[test]
fn a_server_is_built_from_all_its_fields_and_cloned_whole() {
    let a = Server {
        id: id(1),
        cluster_id: id(2),
        name: "s".into(),
        hostname: Some("h".into()),
        os: Some("linux".into()),
        pinned_ip: Some("192.0.2.1".into()),
        platform_paused: true,
        ingest_mode: "Metrics".into(),
        alias: None,
        ip_stick_mode: true,
        created_at: ts(10),
        agent_version: Some("0.8".into()),
        arch: Some("x86_64".into()),
        last_ip: Some("192.0.2.2".into()),
        last_seen_at: Some(ts(20)),
        has_gui: Some(false),
    };
    let b = a.clone();
    let _: (
        Uuid,
        Uuid,
        &String,
        &Option<String>,
        &Option<String>,
        &Option<String>,
    ) = (
        b.id,
        b.cluster_id,
        &b.name,
        &b.hostname,
        &b.os,
        &b.pinned_ip,
    );
    let _: (bool, &String, &Option<String>, bool, Timestamp) = (
        b.platform_paused,
        &b.ingest_mode,
        &b.alias,
        b.ip_stick_mode,
        b.created_at,
    );
    let _: (
        &Option<String>,
        &Option<String>,
        &Option<String>,
        Option<Timestamp>,
        Option<bool>,
    ) = (
        &b.agent_version,
        &b.arch,
        &b.last_ip,
        b.last_seen_at,
        b.has_gui,
    );
    assert_eq!((b.id, b.cluster_id, b.name.as_str()), (id(1), id(2), "s"));
    assert_eq!(
        (
            b.hostname.as_deref(),
            b.os.as_deref(),
            b.pinned_ip.as_deref(),
            b.alias.as_deref()
        ),
        (Some("h"), Some("linux"), Some("192.0.2.1"), None)
    );
    assert_eq!(
        (b.platform_paused, b.ingest_mode.as_str(), b.ip_stick_mode),
        (true, "Metrics", true)
    );
    assert_eq!(
        (
            b.created_at,
            b.agent_version.as_deref(),
            b.arch.as_deref(),
            b.last_ip.as_deref()
        ),
        (ts(10), Some("0.8"), Some("x86_64"), Some("192.0.2.2"))
    );
    assert_eq!((b.last_seen_at, b.has_gui), (Some(ts(20)), Some(false)));
}

#[test]
fn an_alert_rule_is_built_from_all_its_fields_and_cloned_whole() {
    let a = AlertRule {
        id: id(1),
        user_id: id(2),
        cluster_id: id(3),
        metric_key: "cpu.total".into(),
        dimension_filter_json: Some("{\"mount\":\"/\"}".into()),
        comparator: "above".into(),
        warn_enabled: true,
        warn_threshold: 80,
        crit_enabled: false,
        crit_threshold: 95,
        cooldown_seconds: 300,
        channels_json: None,
        target_user_id: Some(id(4)),
        group_id: Some(id(5)),
        created_at: ts(10),
    };
    let b = a.clone();
    let _: (Uuid, Uuid, Uuid, &String, &Option<String>, &String) = (
        b.id,
        b.user_id,
        b.cluster_id,
        &b.metric_key,
        &b.dimension_filter_json,
        &b.comparator,
    );
    let _: (bool, i32, bool, i32, i32) = (
        b.warn_enabled,
        b.warn_threshold,
        b.crit_enabled,
        b.crit_threshold,
        b.cooldown_seconds,
    );
    let _: (&Option<String>, Option<Uuid>, Option<Uuid>, Timestamp) =
        (&b.channels_json, b.target_user_id, b.group_id, b.created_at);
    assert_eq!(
        (b.id, b.user_id, b.cluster_id, b.metric_key.as_str()),
        (id(1), id(2), id(3), "cpu.total")
    );
    assert_eq!(
        (b.dimension_filter_json.as_deref(), b.comparator.as_str()),
        (Some("{\"mount\":\"/\"}"), "above")
    );
    assert_eq!(
        (
            b.warn_enabled,
            b.warn_threshold,
            b.crit_enabled,
            b.crit_threshold,
            b.cooldown_seconds
        ),
        (true, 80, false, 95, 300)
    );
    assert_eq!(
        (
            b.channels_json.as_deref(),
            b.target_user_id,
            b.group_id,
            b.created_at
        ),
        (None, Some(id(4)), Some(id(5)), ts(10))
    );
}

#[test]
fn an_incident_is_built_from_all_its_fields_and_cloned_whole() {
    let a = Incident {
        id: id(1),
        cluster_id: id(2),
        server_id: Some(id(3)),
        title: "t".into(),
        incident_type: "Alert".into(),
        severity: "Critical".into(),
        is_global: true,
        started_at: Some(ts(10)),
        ended_at: None,
        metadata_json: Some("{}".into()),
        acknowledged_at: Some(ts(20)),
        acknowledged_by: Some(id(4)),
        created_at: ts(5),
    };
    let b = a.clone();
    let _: (Uuid, Uuid, Option<Uuid>, &String, &String, &String, bool) = (
        b.id,
        b.cluster_id,
        b.server_id,
        &b.title,
        &b.incident_type,
        &b.severity,
        b.is_global,
    );
    let _: (
        Option<Timestamp>,
        Option<Timestamp>,
        &Option<String>,
        Option<Timestamp>,
        Option<Uuid>,
        Timestamp,
    ) = (
        b.started_at,
        b.ended_at,
        &b.metadata_json,
        b.acknowledged_at,
        b.acknowledged_by,
        b.created_at,
    );
    assert_eq!(
        (b.id, b.cluster_id, b.server_id),
        (id(1), id(2), Some(id(3)))
    );
    assert_eq!(
        (
            b.title.as_str(),
            b.incident_type.as_str(),
            b.severity.as_str(),
            b.is_global
        ),
        ("t", "Alert", "Critical", true)
    );
    assert_eq!(
        (b.started_at, b.ended_at, b.metadata_json.as_deref()),
        (Some(ts(10)), None, Some("{}"))
    );
    assert_eq!(
        (b.acknowledged_at, b.acknowledged_by, b.created_at),
        (Some(ts(20)), Some(id(4)), ts(5))
    );
}

#[test]
fn a_notification_channel_is_built_from_all_its_fields_and_cloned_whole() {
    let a = NotificationChannel {
        id: id(1),
        user_id: id(2),
        channel_type: "Email".into(),
        config_json: "{}".into(),
        display_name: Some("ops".into()),
        verified: true,
        created_at: ts(10),
    };
    let b = a.clone();
    let _: (
        Uuid,
        Uuid,
        &String,
        &String,
        &Option<String>,
        bool,
        Timestamp,
    ) = (
        b.id,
        b.user_id,
        &b.channel_type,
        &b.config_json,
        &b.display_name,
        b.verified,
        b.created_at,
    );
    assert_eq!(
        (
            b.id,
            b.user_id,
            b.channel_type.as_str(),
            b.config_json.as_str()
        ),
        (id(1), id(2), "Email", "{}")
    );
    assert_eq!(
        (b.display_name.as_deref(), b.verified, b.created_at),
        (Some("ops"), true, ts(10))
    );
}

#[test]
fn a_geo_block_and_a_global_geo_block_are_built_from_all_their_fields_and_cloned_whole() {
    let a = GeoBlock {
        id: id(1),
        customer_id: id(2),
        level: "Country".into(),
        code: "XX".into(),
        created_at: ts(10),
    };
    let b = a.clone();
    let _: (Uuid, Uuid, &String, &String, Timestamp) =
        (b.id, b.customer_id, &b.level, &b.code, b.created_at);
    assert_eq!(
        (
            b.id,
            b.customer_id,
            b.level.as_str(),
            b.code.as_str(),
            b.created_at
        ),
        (id(1), id(2), "Country", "XX", ts(10))
    );

    let g = GlobalGeoBlock {
        id: id(3),
        level: "Continent".into(),
        code: "YY".into(),
        block_type: "Block".into(),
        created_at: ts(20),
    };
    let h = g.clone();
    let _: (Uuid, &String, &String, &String, Timestamp) =
        (h.id, &h.level, &h.code, &h.block_type, h.created_at);
    assert_eq!(
        (
            h.id,
            h.level.as_str(),
            h.code.as_str(),
            h.block_type.as_str(),
            h.created_at
        ),
        (id(3), "Continent", "YY", "Block", ts(20))
    );
}

#[test]
fn the_entities_cross_threads_and_are_cloneable_values() {
    fn plain_data<T: Clone + Send + Sync + 'static>() {}
    plain_data::<User>();
    plain_data::<Cluster>();
    plain_data::<Server>();
    plain_data::<AlertRule>();
    plain_data::<Incident>();
    plain_data::<NotificationChannel>();
    plain_data::<GeoBlock>();
    plain_data::<GlobalGeoBlock>();
}

/// A name has one home (the decision of D5 about `AlertRule`): no other module of the crate declares a type called like an
/// entity. The evaluator's slice of the stored rule is `alerting::EvaluatorRule`, not a second `AlertRule`.
#[test]
fn an_entity_name_is_declared_once_in_the_crate_and_in_entities_rs() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    for entry in std::fs::read_dir(&dir).expect("the crate's src") {
        let path = entry.expect("an entry").path();
        if path.extension().is_some_and(|e| e == "rs") {
            files.push(path);
        }
    }
    assert!(files.len() > 20, "the scan found the sources");
    for (name, _) in SHAPES {
        let mut homes = Vec::new();
        for path in &files {
            let text = std::fs::read_to_string(path).expect("readable");
            for line in text.lines() {
                let l = line.trim_start();
                let declares = [
                    "pub struct ",
                    "struct ",
                    "pub enum ",
                    "enum ",
                    "pub type ",
                    "type ",
                ]
                .iter()
                .filter_map(|p| l.strip_prefix(p))
                .any(|rest| {
                    rest.strip_prefix(name).is_some_and(|after| {
                        !after.starts_with(|c: char| c.is_alphanumeric() || c == '_')
                    })
                });
                if declares {
                    homes.push(
                        path.file_name()
                            .expect("a name")
                            .to_string_lossy()
                            .into_owned(),
                    );
                }
            }
        }
        // the test files hold ORACLES with old names on purpose (`alerting_d3a2_qa_tests.rs` copies old structs); only the
        // production files count
        homes.retain(|f| !f.ends_with("_tests.rs"));
        assert_eq!(
            homes,
            vec!["entities.rs".to_string()],
            "{name} is declared in {homes:?}"
        );
    }
}
