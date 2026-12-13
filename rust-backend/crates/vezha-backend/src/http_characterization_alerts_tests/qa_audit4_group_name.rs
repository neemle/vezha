//! AUDIT-4 QA (VEZHA-208), finding N1 of AUDIT-3, database tier, through the real router and the real SQL: the ORDER of the answers of the group
//! create and rename routes for every shape of request the QA could send (every kind of caller, no token, an unknown / deleted / malformed
//! group id, a malformed cluster id, a name with a NUL, past the bound, at the bound in characters and not in bytes, white space, empty, a name
//! equal to the stored one, a stored name longer than the bound), and that a refused request leaves nothing behind (no group, no audit row).
//! The dev's tests are `audit4_group_name`; these are the shapes it does not use.

use axum::http::StatusCode;

use super::{
    Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call, code_of,
    run_sql, scalar,
};

const GROUPS: &str = "/api/clusters/{cluster_id}/alert-rule-groups";
const GROUP: &str = "/api/clusters/{cluster_id}/alert-rule-groups/{group_id}";
const UNKNOWN_GROUP: &str =
    "/api/clusters/{cluster_id}/alert-rule-groups/00000000-0000-4000-8000-0000000000aa";
const MALFORMED_GROUP: &str = "/api/clusters/{cluster_id}/alert-rule-groups/not-a-uuid";
const OTHER_CLUSTER_GROUP: &str =
    "/api/clusters/00000000-0000-4000-8000-0000000000bb/alert-rule-groups/{group_id}";
const MALFORMED_CLUSTER_GROUP: &str = "/api/clusters/zzz/alert-rule-groups/{group_id}";
const NAME_CODE: &str = "0x00050028";

const CALLERS: [Who; 9] = [
    Who::Owner,
    Who::ClusterAdmin,
    Who::Manager,
    Who::Viewer,
    Who::Outsider,
    Who::User,
    Who::Admin,
    Who::Blocked,
    Who::Deleted,
];

type Answer = (StatusCode, Option<String>);

fn answer(r: &super::HttpResponse) -> Answer {
    (r.status, code_of(r))
}

async fn count(built: &Built, table: &str) -> String {
    scalar(built, &format!("SELECT count(*)::text FROM {table}")).await
}

async fn stored_name(built: &Built) -> String {
    scalar(
        built,
        "SELECT name FROM alert_rule_groups WHERE id = '{group_id}'",
    )
    .await
}

/// The JSON text of the names the QA sends, as the literal that goes between the quotes of `"name":"..."`, with what it is.
fn name_literals() -> Vec<(&'static str, String)> {
    vec![
        ("NUL", r#"a\u0000b"#.to_string()),
        ("only a NUL", r#"\u0000"#.to_string()),
        ("NUL last", r#"abc\u0000"#.to_string()),
        ("NUL after 200", format!("{}\\u0000", "x".repeat(200))),
        ("201 ascii", "x".repeat(201)),
        ("1000 ascii", "x".repeat(1000)),
        ("201 two-byte", "\u{e9}".repeat(201)),
        ("201 emoji", "\u{1f600}".repeat(201)),
        (
            "201 emoji as surrogate escapes",
            "\\ud83d\\ude00".repeat(201),
        ),
        ("NUL and 201", format!("\\u0000{}", "x".repeat(201))),
    ]
}

/// Every route shape x every caller x every name that is refused for the NAME: the answer is the answer to a plain name (the role gate, the 404),
/// unless the caller may write, and then it is the one 400. The answer never depends on WHICH bad name it was for a caller who may not write
/// (nothing about the name leaks to a Viewer, an outsider, a blocked or a deleted user). A refused request writes nothing: no group, no audit row.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_bad_name_is_judged_after_the_gate_for_every_caller_on_every_route_shape() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let plain_put = r#"{"name":"qa plain"}"#;
    let plain_post = r#"{"clusterId":"{cluster_id}","name":"qa plain post","cooldownSeconds":120}"#;
    let mut writers_put = 0;
    let mut writers_post = 0;
    for who in CALLERS {
        // the plain answer decides whether this caller writes
        let base_put = call(&built, Some(who), "PUT", GROUP, Some(plain_put)).await;
        let base_post = call(&built, Some(who), "POST", GROUPS, Some(plain_post)).await;
        let may_put = base_put.status == StatusCode::OK;
        let may_post = base_post.status == StatusCode::CREATED;
        writers_put += usize::from(may_put);
        writers_post += usize::from(may_post);
        // the shapes of the path that never reach a write: the answer must not depend on the name
        let path_shapes = [
            UNKNOWN_GROUP,
            MALFORMED_GROUP,
            OTHER_CLUSTER_GROUP,
            MALFORMED_CLUSTER_GROUP,
        ];
        let plain_for_shapes: Vec<Answer> = {
            let mut v = Vec::new();
            for p in path_shapes {
                v.push(answer(
                    &call(&built, Some(who), "PUT", p, Some(plain_put)).await,
                ));
            }
            v
        };
        let audit_before = count(&built, "audit_log").await;
        let groups_before = count(&built, "alert_rule_groups").await;
        let name_before = stored_name(&built).await;
        for (what, literal) in name_literals() {
            let put = format!(r#"{{"name":"{literal}"}}"#);
            let post = format!(
                r#"{{"clusterId":"{{cluster_id}}","name":"{literal}","cooldownSeconds":120}}"#
            );
            let r = call(&built, Some(who), "PUT", GROUP, Some(&put)).await;
            if may_put {
                assert_eq!(
                    answer(&r),
                    (StatusCode::BAD_REQUEST, Some(NAME_CODE.to_string())),
                    "{who:?} rename, {what}: {}",
                    r.text()
                );
            } else {
                assert_eq!(answer(&r), answer(&base_put), "{who:?} rename, {what}");
            }
            let r = call(&built, Some(who), "POST", GROUPS, Some(&post)).await;
            if may_post {
                assert_eq!(
                    answer(&r),
                    (StatusCode::BAD_REQUEST, Some(NAME_CODE.to_string())),
                    "{who:?} create, {what}: {}",
                    r.text()
                );
            } else {
                assert_eq!(answer(&r), answer(&base_post), "{who:?} create, {what}");
            }
            for (i, p) in path_shapes.iter().enumerate() {
                let r = call(&built, Some(who), "PUT", p, Some(&put)).await;
                assert_eq!(
                    answer(&r),
                    plain_for_shapes[i],
                    "{who:?} {p}, {what}: the path decides, not the name"
                );
            }
        }
        // a refused request wrote nothing: no group, no audit row, the name of the group is the one it had
        assert_eq!(
            count(&built, "alert_rule_groups").await,
            groups_before,
            "{who:?}"
        );
        assert_eq!(
            count(&built, "audit_log").await,
            audit_before,
            "{who:?} wrote an audit row"
        );
        assert_eq!(stored_name(&built).await, name_before, "{who:?}");
    }
    assert!(
        writers_put >= 4 && writers_post >= 4,
        "{writers_put} {writers_post}"
    );
}

/// No token: 401 for every name, with the same code for a plain name and for the bad ones (the name is never looked at before the caller is known).
/// A broken JSON text (a lone surrogate escape, which `serde_json` refuses) and a body that is not an object are answered by the extractor of
/// the framework as for every other route: the answer is the same for a caller with a token and for one without (the QA records which).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn without_a_token_every_name_is_401_and_a_broken_json_text_is_the_frameworks_answer() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let plain = call(&built, None, "PUT", GROUP, Some(r#"{"name":"qa plain"}"#)).await;
    assert_eq!(plain.status, StatusCode::UNAUTHORIZED, "{}", plain.text());
    for (what, literal) in name_literals() {
        let put = format!(r#"{{"name":"{literal}"}}"#);
        let post =
            format!(r#"{{"clusterId":"{{cluster_id}}","name":"{literal}","cooldownSeconds":120}}"#);
        let r = call(&built, None, "PUT", GROUP, Some(&put)).await;
        assert_eq!(answer(&r), answer(&plain), "rename, {what}");
        let r = call(&built, None, "PUT", UNKNOWN_GROUP, Some(&put)).await;
        assert_eq!(
            answer(&r),
            answer(&plain),
            "rename of an unknown group, {what}"
        );
        let r = call(&built, None, "POST", GROUPS, Some(&post)).await;
        assert_eq!(
            r.status,
            StatusCode::UNAUTHORIZED,
            "create, {what}: {}",
            r.text()
        );
    }
    // lone surrogates and the like: never a 5xx, never stored, the same answer for every caller (and for a caller without a token)
    for (what, literal) in [
        ("lone high surrogate", r#"\ud800"#),
        ("lone low surrogate", r#"\udc00"#),
        ("high surrogate and a letter", r#"\ud83dx"#),
        ("two high surrogates", r#"\ud800\ud800"#),
        ("reversed pair", r#"\ude00\ud83d"#),
    ] {
        let put = format!(r#"{{"name":"{literal}"}}"#);
        let mut seen: Vec<(String, Answer)> = Vec::new();
        for who in [
            None,
            Some(Who::Owner),
            Some(Who::Viewer),
            Some(Who::Outsider),
        ] {
            let r = call(&built, who, "PUT", GROUP, Some(&put)).await;
            assert!(
                r.status.is_client_error(),
                "{what} {who:?}: {} {}",
                r.status,
                r.text()
            );
            seen.push((format!("{who:?}"), answer(&r)));
        }
        // the callers with a token get one answer (the extractor of the framework, before the handler); a caller without a token gets the
        // same or the 401 (which of the two is recorded in the TESTING.md section of this QA)
        let first = seen[1].1.clone();
        eprintln!("{what}: {seen:?}");
        assert!(
            seen[1..].iter().all(|(_, a)| a.0 == first.0),
            "{what}: {seen:?}"
        );
        assert!(
            seen[0].1.0 == first.0 || seen[0].1.0 == StatusCode::UNAUTHORIZED,
            "{what}: {seen:?}"
        );
    }
    assert_ne!(stored_name(&built).await, "\u{fffd}");
}

/// A deleted group is an unknown one: 404 for the owner too, whatever the name, with the code of the 404 and not the 400 of the name.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_deleted_group_is_404_for_every_name() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let gone = call(&built, Some(Who::Owner), "DELETE", GROUP, None).await;
    assert!(gone.status.is_success(), "{}", gone.text());
    for (what, literal) in name_literals()
        .into_iter()
        .chain([("plain", "qa plain".to_string())])
    {
        let put = format!(r#"{{"name":"{literal}"}}"#);
        for who in [Who::Owner, Who::Admin, Who::Viewer, Who::Outsider] {
            let r = call(&built, Some(who), "PUT", GROUP, Some(&put)).await;
            assert_eq!(
                answer(&r),
                (StatusCode::NOT_FOUND, Some("0x0005001A".to_string())),
                "{who:?} {what}: {}",
                r.text()
            );
        }
    }
}

/// The bound is counted in characters, on create and on rename alike: 200 characters of every width are stored, 201 are refused; the same
/// names are answered the same on both routes (create / rename parity), and so are the names that only look odd (white space, empty, a control
/// character, a non-character, a name that only differs by trailing white space from the stored one).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn create_and_rename_answer_every_name_alike_and_the_bound_is_in_characters() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let widths: [(&str, String); 5] = [
        ("one byte", "x".repeat(200)),
        ("two bytes", "\u{e9}".repeat(200)),
        ("three bytes", "\u{20ac}".repeat(200)),
        ("four bytes", "\u{1f600}".repeat(200)),
        ("a combining mark per character", "e\u{301}".repeat(100)),
    ];
    let mut names: Vec<(String, String)> = widths
        .iter()
        .map(|(w, n)| (format!("200 characters, {w}"), n.clone()))
        .collect();
    for (w, n) in &widths {
        let over = format!("{n}z");
        names.push((format!("201 characters, {w}"), over));
    }
    for (what, n) in [
        ("empty", ""),
        ("one space", " "),
        ("only white space", " \t\u{a0}\u{3000}"),
        ("leading and trailing space", "  padded  "),
        ("line break", "a\nb"),
        ("DEL", "a\u{7f}b"),
        ("SOH", "a\u{1}b"),
        ("line separator", "a\u{2028}b"),
        ("BOM", "\u{feff}a"),
        ("U+FFFE", "a\u{fffe}b"),
        ("U+FFFF", "a\u{ffff}b"),
        ("plane 16 private use", "\u{10fffd}"),
    ] {
        names.push((what.to_string(), n.to_string()));
    }
    let mut unequal = Vec::new();
    for (what, name) in &names {
        let json = serde_json::to_string(name).unwrap();
        let put = format!(r#"{{"name":{json}}}"#);
        let post =
            format!(r#"{{"clusterId":"{{cluster_id}}","name":{json},"cooldownSeconds":120}}"#);
        let r = call(&built, Some(Who::Owner), "PUT", GROUP, Some(&put)).await;
        let c = call(&built, Some(Who::Owner), "POST", GROUPS, Some(&post)).await;
        // a refusal is 400 and the same code on both routes; an acceptance is 200 on one and 201 on the other
        let both_accept = r.status == StatusCode::OK && c.status == StatusCode::CREATED;
        let both_refuse = r.status == StatusCode::BAD_REQUEST
            && c.status == StatusCode::BAD_REQUEST
            && code_of(&r) == code_of(&c);
        if !(both_accept || both_refuse) {
            unequal.push(format!(
                "{what}: rename {} {}, create {} {}",
                r.status,
                r.text(),
                c.status,
                c.text()
            ));
        }
        let over = name.chars().count() > 200;
        assert_eq!(
            both_refuse,
            over,
            "{what}: only a name past 200 characters is refused ({} chars)",
            name.chars().count()
        );
        if both_accept {
            assert_eq!(&stored_name(&built).await, name, "{what}: stored as sent");
            let created: String = scalar(
                &built,
                &format!(
                    "SELECT name FROM alert_rule_groups WHERE id = '{}'",
                    c.json()["id"].as_str().unwrap()
                ),
            )
            .await;
            assert_eq!(&created, name, "{what}: created as sent");
        }
    }
    assert!(
        unequal.is_empty(),
        "create and rename differ:\n{}",
        unequal.join("\n")
    );
}

/// The stored name is judged in Rust now: a name equal to the stored one is a no-op rename on every length, and NUL in it is not the stored name.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_name_equal_to_the_stored_one_is_a_no_op_at_every_length_and_a_variation_of_it_is_not() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    for (what, stored) in [
        ("short", "kept".to_string()),
        ("exactly 200", "k".repeat(200)),
        ("201", "k".repeat(201)),
        ("3000", "k".repeat(3000)),
        ("3000 characters of three bytes", "\u{20ac}".repeat(3000)),
    ] {
        run_sql(
            &built,
            &format!("UPDATE alert_rule_groups SET name = '{stored}' WHERE id = '{{group_id}}'"),
        )
        .await;
        let json = serde_json::to_string(&stored).unwrap();
        // its own name back: accepted, whatever the length
        let r = call(
            &built,
            Some(Who::Owner),
            "PUT",
            GROUP,
            Some(&format!(r#"{{"name":{json}}}"#)),
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "{what}: {}", r.text());
        assert_eq!(stored_name(&built).await, stored, "{what}");
        // its own name plus a NUL: the 400 of the NUL, not the answer of a rename to the stored name
        let with_nul = format!(r#"{{"name":"{}\u0000"}}"#, stored.replace('\\', "\\\\"));
        let r = call(&built, Some(Who::Owner), "PUT", GROUP, Some(&with_nul)).await;
        assert_eq!(
            answer(&r),
            (StatusCode::BAD_REQUEST, Some(NAME_CODE.to_string())),
            "{what}, stored name and a NUL: {}",
            r.text()
        );
        // its own name with one character more or less: a name past the bound is refused when it is not the stored one
        let longer = format!(r#"{{"name":"{stored}z"}}"#);
        let r = call(&built, Some(Who::Owner), "PUT", GROUP, Some(&longer)).await;
        let past = stored.chars().count() + 1 > 200;
        assert_eq!(
            r.status == StatusCode::BAD_REQUEST,
            past,
            "{what}, one more: {}",
            r.text()
        );
        assert_eq!(
            stored_name(&built).await,
            if past {
                stored.clone()
            } else {
                format!("{stored}z")
            },
            "{what}"
        );
        // a case or white space variation of a long stored name is another name, refused
        run_sql(
            &built,
            &format!("UPDATE alert_rule_groups SET name = '{stored}' WHERE id = '{{group_id}}'"),
        )
        .await;
        let padded = format!(r#"{{"name":"{stored} "}}"#);
        let r = call(&built, Some(Who::Owner), "PUT", GROUP, Some(&padded)).await;
        let past = stored.chars().count() + 1 > 200;
        assert_eq!(
            r.status == StatusCode::BAD_REQUEST,
            past,
            "{what}, trailing space: {}",
            r.text()
        );
    }
}

/// A name of 5 characters is renamed by the creator who has since lost the role (the gate is the same as before); a name past the bound on a
/// group of ANOTHER cluster's path is the 404 and never the 400 (an outsider learns nothing).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_group_of_another_clusters_path_is_404_before_the_name() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let long = "x".repeat(300);
    for who in [Who::Owner, Who::Admin, Who::Outsider] {
        let plain = call(
            &built,
            Some(who),
            "PUT",
            OTHER_CLUSTER_GROUP,
            Some(r#"{"name":"ok"}"#),
        )
        .await;
        let body = format!(r#"{{"name":"{long}"}}"#);
        let r = call(&built, Some(who), "PUT", OTHER_CLUSTER_GROUP, Some(&body)).await;
        assert_eq!(answer(&r), answer(&plain), "{who:?}");
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{who:?}: {}", r.text());
    }
}

/// The other text input of the same two routes, `channelsJson`: a NUL in it, on create and on rename, for the caller who may write and for one who
/// may not. The finding was the 500 and the order; the QA records what this field does (it is not in the finding).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn channels_json_with_a_nul_is_a_500_after_the_gate_pinned_as_finding_n6() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let put = r#"{"channelsJson":"[\"a\\u0000b\"]"}"#;
    let put_raw_nul = r#"{"channelsJson":"[\"a\u0000b\"]"}"#;
    let post = r#"{"clusterId":"{cluster_id}","name":"qa nul channels","cooldownSeconds":120,"channelsJson":"[\"a\u0000b\"]"}"#;
    let before = count(&built, "alert_rule_groups").await;
    for who in [Who::Viewer, Who::Outsider, Who::Blocked] {
        let plain = call(
            &built,
            Some(who),
            "PUT",
            GROUP,
            Some(r#"{"channelsJson":"[]"}"#),
        )
        .await;
        for body in [put, put_raw_nul] {
            let r = call(&built, Some(who), "PUT", GROUP, Some(body)).await;
            assert_eq!(
                answer(&r),
                answer(&plain),
                "{who:?} rename, denied: {}",
                r.text()
            );
        }
        let plain = call(
            &built,
            Some(who),
            "POST",
            GROUPS,
            Some(r#"{"clusterId":"{cluster_id}","name":"qa p","cooldownSeconds":120}"#),
        )
        .await;
        let r = call(&built, Some(who), "POST", GROUPS, Some(post)).await;
        assert_eq!(
            answer(&r),
            answer(&plain),
            "{who:?} create, denied: {}",
            r.text()
        );
    }
    assert_eq!(count(&built, "alert_rule_groups").await, before);
    // the caller who may write. PINNED AS FINDING N6 (it is not what it should do): a real NUL in `channelsJson` (the same defect as N1 in
    // the other text field of the two routes) is the 500 of the failed update / insert, after the gate (so no information leaks to a caller
    // who may not write) and nothing is stored. The text with a backslash and the digits `u0000` is plain text and is stored.
    let r = call(&built, Some(Who::Owner), "PUT", GROUP, Some(put)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = call(&built, Some(Who::Owner), "PUT", GROUP, Some(put_raw_nul)).await;
    assert_eq!(
        (r.status, code_of(&r).as_deref()),
        (StatusCode::INTERNAL_SERVER_ERROR, Some("0x00FF0002")),
        "pinned defect N6, rename: {}",
        r.text()
    );
    let r = call(&built, Some(Who::Owner), "POST", GROUPS, Some(post)).await;
    assert_eq!(
        r.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "pinned defect N6, create: {}",
        r.text()
    );
    assert_eq!(count(&built, "alert_rule_groups").await, before);
}
