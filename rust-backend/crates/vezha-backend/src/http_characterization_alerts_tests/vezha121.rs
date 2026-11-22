//! VEZHA-121: an id-addressed route under `/api/clusters/{cluster_id}/...` binds the object to the
//! PATH cluster. A rule, a rule group, a process favourite or an incident of another cluster
//! answers exactly like an unknown id of the route (its own status, code and text), for every
//! caller, whether or not the caller is also a member of the object's cluster; and the creator of
//! a rule, group or favourite who is not in the cluster any more is refused by the route's own 403.
//!
//! The world is the alerts suite's: cluster A (owner, a cluster Admin, a Manager, a Viewer), the
//! outsider, and cluster B owned by a user who is none of them, with a rule, a group, a favourite
//! and an incident. Everything here runs on the database tier (the real router, real SQL).

use axum::http::StatusCode;

use super::{
    Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call, code_of,
    run_sql, scalar, world_id,
};

const UNKNOWN: &str = "00000000-0000-0000-0000-000000000000";

/// One id-addressed route: `{id}` of the path is the object's id.
struct Route {
    label: &'static str,
    method: &'static str,
    path: &'static str,
    body: Option<&'static str>,
    /// the world name of the object of cluster B this route is aimed at
    foreign: &'static str,
}

const ROUTES: &[Route] = &[
    Route {
        label: "GET incident",
        method: "GET",
        path: "/api/clusters/{cluster_id}/incidents/{id}",
        body: None,
        foreign: "foreign_incident_id",
    },
    Route {
        label: "GET incident events",
        method: "GET",
        path: "/api/clusters/{cluster_id}/incidents/{id}/events",
        body: None,
        foreign: "foreign_incident_id",
    },
    Route {
        label: "GET incident metrics",
        method: "GET",
        path: "/api/clusters/{cluster_id}/incidents/{id}/metrics",
        body: None,
        foreign: "foreign_incident_id",
    },
    Route {
        label: "POST incident acknowledge",
        method: "POST",
        path: "/api/clusters/{cluster_id}/incidents/{id}/acknowledge",
        body: None,
        foreign: "foreign_incident_id",
    },
    Route {
        label: "PUT alert rule",
        method: "PUT",
        path: "/api/clusters/{cluster_id}/alert-rules/{id}",
        body: Some(r#"{"warnThreshold":65,"cooldownSeconds":900}"#),
        foreign: "foreign_rule_id",
    },
    Route {
        label: "DELETE alert rule",
        method: "DELETE",
        path: "/api/clusters/{cluster_id}/alert-rules/{id}",
        body: None,
        foreign: "foreign_rule_id",
    },
    Route {
        label: "GET rule group",
        method: "GET",
        path: "/api/clusters/{cluster_id}/alert-rule-groups/{id}",
        body: None,
        foreign: "foreign_group_id",
    },
    Route {
        label: "PUT rule group",
        method: "PUT",
        path: "/api/clusters/{cluster_id}/alert-rule-groups/{id}",
        body: Some(r#"{"name":"taken over","cooldownSeconds":45}"#),
        foreign: "foreign_group_id",
    },
    Route {
        label: "DELETE rule group",
        method: "DELETE",
        path: "/api/clusters/{cluster_id}/alert-rule-groups/{id}",
        body: None,
        foreign: "foreign_group_id",
    },
    Route {
        label: "DELETE process favourite",
        method: "DELETE",
        path: "/api/clusters/{cluster_id}/process-favorites/{id}",
        body: None,
        foreign: "foreign_favorite_id",
    },
];

const CALLERS: &[Who] = &[
    Who::Owner,
    Who::ClusterAdmin,
    Who::Manager,
    Who::Viewer,
    Who::Outsider,
    Who::Admin,
];

/// Puts the objects of cluster B back as the world made them, with `creator` as their creator, so
/// that every call of the matrix starts from the same rows (a delete or a rename of one call must
/// not change the answer of the next).
fn restore_sql(creator: &str) -> String {
    format!(
        "
INSERT INTO alert_rule_groups (id, user_id, cluster_id, name, cooldown_seconds, channels_json, created_at)
VALUES ('{{foreign_group_id}}', '{{{creator}}}', '{{other_cluster_id}}', 'foreign group', 300, NULL, NOW())
ON CONFLICT (id) DO UPDATE SET user_id = EXCLUDED.user_id, name = 'foreign group', cooldown_seconds = 300;
INSERT INTO alert_rules (id, user_id, cluster_id, metric_key, dimension_filter_json, comparator, warn_enabled,
                         warn_threshold, crit_enabled, crit_threshold, cooldown_seconds, channels_json,
                         target_user_id, group_id, created_at)
VALUES ('{{foreign_rule_id}}', '{{{creator}}}', '{{other_cluster_id}}', 'cpu.total', NULL, 'Above', true, 85, false, 0,
        300, NULL, NULL, '{{foreign_group_id}}', NOW())
ON CONFLICT (id) DO UPDATE SET user_id = EXCLUDED.user_id, warn_threshold = 85, cooldown_seconds = 300,
                               comparator = 'Above', group_id = '{{foreign_group_id}}';
INSERT INTO process_favorites (id, user_id, cluster_id, cmdline_pattern, display_name, created_at)
VALUES ('{{foreign_favorite_id}}', '{{{creator}}}', '{{other_cluster_id}}', 'redis', 'redis', NOW())
ON CONFLICT (id) DO UPDATE SET user_id = EXCLUDED.user_id;
UPDATE incidents SET acknowledged_at = NULL, acknowledged_by = NULL WHERE id = '{{foreign_incident_id}}';
"
    )
}

/// What the foreign objects look like, as one line: nothing a refused call did is invisible.
async fn foreign_state(built: &Built) -> String {
    scalar(
        built,
        "SELECT concat_ws(' | ',
            (SELECT count(*) || ' rules ' || coalesce(max(warn_threshold)::int::text, '-') || ' ' || coalesce(max(cooldown_seconds)::text, '-')
               FROM alert_rules WHERE id = '{foreign_rule_id}'),
            (SELECT count(*) || ' groups ' || coalesce(max(name), '-') || ' ' || coalesce(max(cooldown_seconds)::text, '-')
               FROM alert_rule_groups WHERE id = '{foreign_group_id}'),
            (SELECT count(*) || ' favourites' FROM process_favorites WHERE id = '{foreign_favorite_id}'),
            (SELECT count(*) || ' acknowledged incidents' FROM incidents
              WHERE id = '{foreign_incident_id}' AND acknowledged_at IS NOT NULL),
            (SELECT count(*) || ' rules in the group' FROM alert_rules
              WHERE group_id = '{foreign_group_id}'))",
    )
    .await
}

const FOREIGN_STATE: &str = "1 rules 85 300 | 1 groups foreign group 300 | 1 favourites | 0 acknowledged incidents | 1 rules in the group";

/// The headers of an answer that can say anything about the object (the clock and a per-request
/// id differ between any two calls and are left out).
fn stable_headers(response: &crate::http_harness::HttpResponse) -> Vec<(String, String)> {
    let mut headers: Vec<(String, String)> = response
        .headers
        .iter()
        .filter(|(name, _)| !matches!(name.as_str(), "date" | "x-request-id" | "request-id"))
        .map(|(name, value)| {
            (
                name.as_str().to_string(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            )
        })
        .collect();
    headers.sort();
    headers
}

/// Every route x every caller: the object of cluster B through the path of cluster A answers
/// byte for byte what the unknown id answers, and writes nothing. Returns the rows that do not.
async fn matrix(built: &Built, creator: &str) -> Vec<String> {
    let mut wrong = Vec::new();
    for route in ROUTES {
        let foreign = world_id(built, route.foreign);
        for &who in CALLERS {
            run_sql(built, &restore_sql(creator)).await;
            let state_before = foreign_state(built).await;
            let path_of = |id: &str| route.path.replace("{id}", id);
            let other = call(
                built,
                Some(who),
                route.method,
                &path_of(&foreign),
                route.body,
            )
            .await;
            let state_after = foreign_state(built).await;
            let unknown = call(
                built,
                Some(who),
                route.method,
                &path_of(UNKNOWN),
                route.body,
            )
            .await;
            let row = format!("{} as {}", route.label, who.short());
            if (other.status, other.text()) != (unknown.status, unknown.text()) {
                wrong.push(format!(
                    "{row}: the object of cluster B answers {} {} but an unknown id answers {} {}",
                    other.status,
                    other.text(),
                    unknown.status,
                    unknown.text()
                ));
            }
            // the headers too (QA): an answer that differs only in a header is still an oracle
            if stable_headers(&other) != stable_headers(&unknown) {
                wrong.push(format!(
                    "{row}: the headers of the object of cluster B ({:?}) are not those of an unknown id ({:?})",
                    stable_headers(&other),
                    stable_headers(&unknown)
                ));
            }
            if other.status.is_success() {
                wrong.push(format!("{row}: succeeded on the object of cluster B"));
            }
            if state_after != state_before {
                wrong.push(format!(
                    "{row}: changed the object of cluster B ({state_before} -> {state_after})"
                ));
            }
            // a caller with a seat in cluster A is told 404 by every route (the acknowledge route
            // asks for the path cluster's membership first: an outsider is told 403 for both)
            if who != Who::Outsider && other.status != StatusCode::NOT_FOUND {
                wrong.push(format!("{row}: {} instead of 404", other.status));
            }
        }
    }
    wrong
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_object_of_another_cluster_answers_like_an_unknown_id_on_every_route_for_every_role() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    run_sql(&built, &restore_sql("other_owner_user_id")).await;
    assert_eq!(foreign_state(&built).await, FOREIGN_STATE);
    let wrong = matrix(&built, "other_owner_user_id").await;
    eprintln!(
        "VEZHA-121 matrix ({} routes x {} callers), {} wrong rows:\n{}",
        ROUTES.len(),
        CALLERS.len(),
        wrong.len(),
        wrong.join("\n")
    );
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The caller is ALSO a member of cluster B and made the objects there (the strongest form of the
/// defect: the object's own cluster lets them in, so only the binding to the path can refuse).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_member_of_both_clusters_is_refused_the_object_of_b_through_the_path_of_a() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    run_sql(
        &built,
        "INSERT INTO cluster_members (cluster_id, user_id, role) VALUES \
           ('{other_cluster_id}', '{owner_user_id}', 'Admin'), \
           ('{other_cluster_id}', '{admin_user_id}', 'Admin'), \
           ('{other_cluster_id}', '{manager_user_id}', 'Manager'), \
           ('{other_cluster_id}', '{user_id}', 'Viewer')",
    )
    .await;
    // the owner of A made the rule, the group and the favourite of B; the Manager, Viewer and
    // cluster Admin are members of B too (the incident is theirs to read as well)
    let wrong = matrix(&built, "owner_user_id").await;
    eprintln!(
        "VEZHA-121 dual-member matrix: {} wrong rows:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));

    // through the path of B itself the same callers reach the objects (valid traffic unchanged)
    run_sql(&built, &restore_sql("owner_user_id")).await;
    let incident = world_id(&built, "foreign_incident_id");
    let read = call(
        &built,
        Some(Who::Owner),
        "GET",
        &format!(
            "/api/clusters/{}/incidents/{incident}",
            world_id(&built, "other_cluster_id")
        ),
        None,
    )
    .await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.text());
    let b = world_id(&built, "other_cluster_id");
    let group = world_id(&built, "foreign_group_id");
    let rule = world_id(&built, "foreign_rule_id");
    let favorite = world_id(&built, "foreign_favorite_id");
    for (method, path, body, want) in [
        (
            "GET",
            format!("/api/clusters/{b}/alert-rule-groups/{group}"),
            None,
            StatusCode::OK,
        ),
        (
            "PUT",
            format!("/api/clusters/{b}/alert-rule-groups/{group}"),
            Some(r#"{"name":"renamed in b"}"#),
            StatusCode::OK,
        ),
        (
            "PUT",
            format!("/api/clusters/{b}/alert-rules/{rule}"),
            Some(r#"{"warnThreshold":66}"#),
            StatusCode::OK,
        ),
        (
            "DELETE",
            format!("/api/clusters/{b}/process-favorites/{favorite}"),
            None,
            StatusCode::NO_CONTENT,
        ),
        (
            "DELETE",
            format!("/api/clusters/{b}/alert-rules/{rule}"),
            None,
            StatusCode::NO_CONTENT,
        ),
        (
            "DELETE",
            format!("/api/clusters/{b}/alert-rule-groups/{group}"),
            None,
            StatusCode::NO_CONTENT,
        ),
    ] {
        let response = call(&built, Some(Who::Owner), method, &path, body).await;
        assert_eq!(
            response.status,
            want,
            "{method} {path}: {}",
            response.text()
        );
    }
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM alert_rules WHERE id = '{foreign_rule_id}'"
        )
        .await,
        "0"
    );
}

/// The creator of a rule, a group or a favourite who has no access to its cluster is refused by
/// the route's own 403 (they could change and delete them before); the platform admin, who has
/// access to every cluster, is not.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_creator_of_an_object_who_has_no_access_to_its_cluster_is_refused_by_the_route() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let b = world_id(&built, "other_cluster_id");
    // the Viewer of A (no seat in B) is the creator of the rule, group and favourite of B
    let creator = "user_id";
    let routes: [(&str, &str, String, Option<&str>, &str); 5] = [
        (
            "PUT alert rule",
            "PUT",
            format!(
                "/api/clusters/{b}/alert-rules/{}",
                world_id(&built, "foreign_rule_id")
            ),
            Some(r#"{"warnThreshold":65}"#),
            "0x00050006",
        ),
        (
            "DELETE alert rule",
            "DELETE",
            format!(
                "/api/clusters/{b}/alert-rules/{}",
                world_id(&built, "foreign_rule_id")
            ),
            None,
            "0x0005000A",
        ),
        (
            "PUT rule group",
            "PUT",
            format!(
                "/api/clusters/{b}/alert-rule-groups/{}",
                world_id(&built, "foreign_group_id")
            ),
            Some(r#"{"name":"taken over"}"#),
            "0x0005001B",
        ),
        (
            "DELETE rule group",
            "DELETE",
            format!(
                "/api/clusters/{b}/alert-rule-groups/{}",
                world_id(&built, "foreign_group_id")
            ),
            None,
            "0x0005001E",
        ),
        (
            "DELETE process favourite",
            "DELETE",
            format!(
                "/api/clusters/{b}/process-favorites/{}",
                world_id(&built, "foreign_favorite_id")
            ),
            None,
            "0x000F0009",
        ),
    ];
    let mut wrong = Vec::new();
    for (label, method, path, body, code) in &routes {
        run_sql(&built, &restore_sql(creator)).await;
        let before = foreign_state(&built).await;
        let response = call(&built, Some(Who::Viewer), method, path, *body).await;
        let after = foreign_state(&built).await;
        if response.status != StatusCode::FORBIDDEN
            || code_of(&response).as_deref().map(str::to_lowercase) != Some(code.to_lowercase())
        {
            wrong.push(format!("{label}: {} {}", response.status, response.text()));
        }
        if before != after {
            wrong.push(format!("{label}: wrote ({before} -> {after})"));
        }
        // the platform admin acts in every cluster: the same call succeeds for them
        run_sql(&built, &restore_sql(creator)).await;
        let admin = call(&built, Some(Who::Admin), method, path, *body).await;
        if !admin.status.is_success() {
            wrong.push(format!(
                "{label} as platform admin: {} {}",
                admin.status,
                admin.text()
            ));
        }
    }
    eprintln!(
        "VEZHA-121 creators outside the cluster: {} wrong rows:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

// ---------------------------------------------------------------------------
// The comparison itself and the in-memory store (no database)
// ---------------------------------------------------------------------------

#[test]
fn the_path_cluster_is_compared_as_a_uuid_and_anything_else_is_not_the_cluster() {
    use crate::{
        ApiError, path_cluster_owns, path_cluster_owns_server, require_object_in_path_cluster,
    };
    let cluster = uuid::Uuid::parse_str("0a1b2c3d-0000-4000-8000-00000000000a").unwrap();
    let unknown = || ApiError::not_found(0x00050005, "alert rule not found");
    assert!(path_cluster_owns(&cluster.to_string(), cluster));
    assert!(path_cluster_owns(
        &cluster.to_string().to_uppercase(),
        cluster
    ));
    assert!(require_object_in_path_cluster(&cluster.to_string(), cluster, unknown).is_ok());
    for other in [
        uuid::Uuid::nil().to_string(),
        "not-a-uuid".to_string(),
        String::new(),
        format!(" {cluster}"),
        format!("{cluster} "),
    ] {
        assert!(!path_cluster_owns(&other, cluster), "{other:?}");
        let refused = require_object_in_path_cluster(&other, cluster, unknown)
            .expect_err("a path that is not the cluster is refused");
        assert_eq!(refused.status, StatusCode::NOT_FOUND, "{other:?}");
    }
    // the server rule of VEZHA-145 is the same comparison
    assert!(path_cluster_owns_server(&cluster.to_string(), cluster));
    assert!(!path_cluster_owns_server("not-a-uuid", cluster));
}

#[tokio::test]
async fn in_memory_a_rule_of_another_cluster_is_not_found_through_this_path() {
    use crate::http_harness::{TestApp, TestRequest, next_client_ip};
    use crate::oidc_stub::TokenSpec;
    let app = TestApp::in_memory().await;
    let token = app.stub.mint(&TokenSpec::user("owner@vezha121.test"));
    let send = |method: &'static str, path: String, body: Option<&'static str>| {
        let (app, token) = (&app, token.clone());
        async move {
            let mut request = TestRequest::new(method, &path)
                .client_ip(&next_client_ip())
                .bearer(&token);
            if let Some(body) = body {
                request = request.json_body(body);
            }
            app.fetch(request).await
        }
    };
    let mut clusters = Vec::new();
    for body in [
        r#"{"name":"a","offlineThresholdSeconds":300}"#,
        r#"{"name":"b","offlineThresholdSeconds":300}"#,
    ] {
        let created = send("POST", "/api/clusters".to_string(), Some(body)).await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
        clusters.push(created.json()["id"].as_str().unwrap().to_string());
    }
    let (a, b) = (&clusters[0], &clusters[1]);
    let body = Some(
        r#"{"clusterId":"x","metricKey":"cpu.total","comparator":"Above","warnEnabled":true,"warnThreshold":70,"critEnabled":false}"#,
    );
    let mut rules = Vec::new();
    for _ in 0..2 {
        let created = send("POST", format!("/api/clusters/{a}/alert-rules"), body).await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
        rules.push(created.json()["id"].as_str().unwrap().to_string());
    }
    let update = Some(r#"{"warnThreshold":65}"#);
    let unknown = "00000000-0000-0000-0000-000000000000";
    // the path of B finds no rule of A, exactly as it finds none for an unknown id
    let put_other = send(
        "PUT",
        format!("/api/clusters/{b}/alert-rules/{}", rules[0]),
        update,
    )
    .await;
    let put_unknown = send(
        "PUT",
        format!("/api/clusters/{b}/alert-rules/{unknown}"),
        update,
    )
    .await;
    assert_eq!(
        put_other.status,
        StatusCode::NOT_FOUND,
        "{}",
        put_other.text()
    );
    assert_eq!(code_of(&put_other).as_deref(), Some("0x00050007"));
    assert_eq!(
        (put_other.status, put_other.text()),
        (put_unknown.status, put_unknown.text())
    );
    let del_other = send(
        "DELETE",
        format!("/api/clusters/{b}/alert-rules/{}", rules[0]),
        None,
    )
    .await;
    let del_unknown = send(
        "DELETE",
        format!("/api/clusters/{b}/alert-rules/{unknown}"),
        None,
    )
    .await;
    assert_eq!(
        del_other.status,
        StatusCode::NOT_FOUND,
        "{}",
        del_other.text()
    );
    assert_eq!(code_of(&del_other).as_deref(), Some("0x0005000B"));
    assert_eq!(
        (del_other.status, del_other.text()),
        (del_unknown.status, del_unknown.text())
    );
    // nothing was changed, and the rule's own cluster still serves both
    let list = send("GET", format!("/api/clusters/{a}/alert-rules"), None).await;
    assert_eq!(
        list.json().as_array().map(Vec::len),
        Some(2),
        "{}",
        list.text()
    );
    let put = send(
        "PUT",
        format!("/api/clusters/{a}/alert-rules/{}", rules[0]),
        update,
    )
    .await;
    assert_eq!(put.status, StatusCode::OK, "{}", put.text());
    assert_eq!(put.json()["warnThreshold"], 65.0);
    let del = send(
        "DELETE",
        format!("/api/clusters/{a}/alert-rules/{}", rules[1]),
        None,
    )
    .await;
    assert_eq!(del.status, StatusCode::NO_CONTENT, "{}", del.text());
}

/// QA (VEZHA-121): the in-memory twins of GET incident and GET incident events, which the database
/// matrix cannot reach. The caller owns BOTH clusters, so only the binding to the path refuses.
#[tokio::test]
async fn in_memory_an_incident_of_another_cluster_is_not_found_through_this_path() {
    use crate::http_harness::{TestApp, TestRequest, next_client_ip};
    use crate::oidc_stub::TokenSpec;
    let app = TestApp::in_memory().await;
    let token = app.stub.mint(&TokenSpec::user("owner@vezha121.test"));
    let send = |method: &'static str, path: String, body: Option<&'static str>| {
        let (app, token) = (&app, token.clone());
        async move {
            let mut request = TestRequest::new(method, &path)
                .client_ip(&next_client_ip())
                .bearer(&token);
            if let Some(body) = body {
                request = request.json_body(body);
            }
            app.fetch(request).await
        }
    };
    let mut clusters = Vec::new();
    for body in [
        r#"{"name":"a","offlineThresholdSeconds":300}"#,
        r#"{"name":"b","offlineThresholdSeconds":300}"#,
    ] {
        let created = send("POST", "/api/clusters".to_string(), Some(body)).await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
        clusters.push(created.json()["id"].as_str().unwrap().to_string());
    }
    let (a, b) = (&clusters[0], &clusters[1]);
    let incident = uuid::Uuid::new_v4();
    {
        let mut store = app.state.store.write().await;
        store.incidents.insert(
            incident,
            crate::Incident {
                id: incident,
                cluster_id: uuid::Uuid::parse_str(a).unwrap(),
                server_id: None,
                title: "in memory".to_string(),
                incident_type: "MetricAlert".to_string(),
                severity: "Warning".to_string(),
                is_global: true,
                started_at: Some(crate::datetime::now()),
                ended_at: None,
                metadata_json: None,
                acknowledged_at: None,
                acknowledged_by: None,
                created_at: crate::datetime::now(),
            },
        );
    }
    for (suffix, code) in [("", "0x00040008"), ("/events", "0x0004000E")] {
        let own = send(
            "GET",
            format!("/api/clusters/{a}/incidents/{incident}{suffix}"),
            None,
        )
        .await;
        assert_eq!(own.status, StatusCode::OK, "{suffix}: {}", own.text());
        let other = send(
            "GET",
            format!("/api/clusters/{b}/incidents/{incident}{suffix}"),
            None,
        )
        .await;
        let unknown = send(
            "GET",
            format!("/api/clusters/{b}/incidents/{UNKNOWN}{suffix}"),
            None,
        )
        .await;
        assert_eq!(
            other.status,
            StatusCode::NOT_FOUND,
            "{suffix}: {}",
            other.text()
        );
        assert_eq!(code_of(&other).as_deref(), Some(code), "{suffix}");
        assert_eq!(
            (other.status, other.text(), stable_headers(&other)),
            (unknown.status, unknown.text(), stable_headers(&unknown)),
            "{suffix}"
        );
    }
}
