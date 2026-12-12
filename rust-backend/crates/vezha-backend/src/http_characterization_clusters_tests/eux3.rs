//! VEZHA-208 E-UX3 (finding Q2 of the E-UX2 QA, found only by the real run): the answer of a RECONNECT
//! code carries the `serverId` the code is for.
//!
//! Before this slice the answer of `POST .../servers/{id}/reconnect-otp` was `{"otp", "expiresAt"}` and
//! nothing told a client that it was a reconnect code; the page decided the kind of its card by that very
//! field, so a reconnect code was drawn as a join code with a command the enrolment service refuses
//! (`[0x000C0002]`). Every unit spec of the page mocked the answer WITH the field.
//!
//! * plain tier: the wire form of `OtpResponse` (camel case, present only when set);
//! * database tier, through the real router and the real SQL: the reconnect answer names the server of the
//!   route (not the cluster, not another server), the join answer names none, and BOTH answers stay inside
//!   the `OtpResponse` schema of `swagger.json` (every key documented, every required key present): the
//!   document and the route cannot drift apart again. The golden transcript
//!   (`generate_reconnect_otp_as_owner.snap`) is read by the frontend's contract spec
//!   (`server-list.eux3.spec.ts`), which is the other half of the contract.

use axum::http::StatusCode;

use super::{GENERATE_OTP, RECONNECT_OTP, SUITE};
use crate::characterization::{
    Env, TestDirs, Who, assert_clean_environment, build_database_app, call, scalar,
};
use crate::http::dto::clusters::OtpResponse;

/// `(properties, required)` of the `OtpResponse` schema of the swagger document.
fn swagger_otp_response() -> (Vec<String>, Vec<String>) {
    let doc: serde_json::Value =
        serde_json::from_str(include_str!("../swagger.json")).expect("swagger.json parses");
    let schema = &doc["components"]["schemas"]["OtpResponse"];
    let names = |value: &serde_json::Value| -> Vec<String> {
        value
            .as_object()
            .map(|o| o.keys().cloned().collect())
            .or_else(|| {
                value.as_array().map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
            })
            .expect("OtpResponse has properties and required")
    };
    (names(&schema["properties"]), names(&schema["required"]))
}

fn assert_inside_the_schema(body: &serde_json::Value, what: &str) {
    let (properties, required) = swagger_otp_response();
    let keys: Vec<String> = body
        .as_object()
        .expect("an object")
        .keys()
        .cloned()
        .collect();
    for key in &keys {
        assert!(
            properties.contains(key),
            "{what}: the answer has the key {key:?} that swagger.json does not document ({properties:?})"
        );
    }
    for key in &required {
        assert!(
            keys.contains(key),
            "{what}: swagger.json requires {key:?} and the answer lacks it ({keys:?})"
        );
    }
}

#[test]
fn the_wire_form_names_the_server_in_camel_case_and_only_when_there_is_one() {
    let reconnect = serde_json::to_value(OtpResponse {
        otp: "CODE".to_string(),
        expires_at: "2026-12-05T10:10:00Z".to_string(),
        replaced_previous: None,
        previous_expires_at: None,
        server_id: Some("11111111-2222-3333-4444-555555555555".to_string()),
    })
    .expect("serialises");
    assert_eq!(
        reconnect,
        serde_json::json!({
            "otp": "CODE",
            "expiresAt": "2026-12-05T10:10:00Z",
            "serverId": "11111111-2222-3333-4444-555555555555"
        })
    );
    let join = serde_json::to_value(OtpResponse {
        otp: "CODE".to_string(),
        expires_at: "2026-12-05T10:10:00Z".to_string(),
        replaced_previous: Some(false),
        previous_expires_at: None,
        server_id: None,
    })
    .expect("serialises");
    assert!(
        join.get("serverId").is_none(),
        "a join code names no server (not even null): {join}"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_reconnect_code_names_the_server_of_the_route_and_a_join_code_names_none() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let server_id = scalar(&built, "SELECT '{server_id}'::text").await;
    let cluster_id = scalar(&built, "SELECT '{cluster_id}'::text").await;
    assert_ne!(server_id, cluster_id, "the fixture's two ids differ");

    let reconnect = call(&built, Some(Who::Owner), "POST", RECONNECT_OTP, Some("{}")).await;
    assert_eq!(reconnect.status, StatusCode::OK, "{}", reconnect.text());
    let body = reconnect.json();
    assert_eq!(
        body["serverId"].as_str(),
        Some(server_id.as_str()),
        "the reconnect answer names the server the code is for: {body}"
    );
    assert!(
        body["otp"].is_string() && body["expiresAt"].is_string(),
        "{body}"
    );
    assert_inside_the_schema(&body, "the reconnect answer");

    let join = call(&built, Some(Who::Owner), "POST", GENERATE_OTP, Some("{}")).await;
    assert_eq!(join.status, StatusCode::OK, "{}", join.text());
    let body = join.json();
    assert!(
        body.get("serverId").is_none(),
        "a join code belongs to the cluster, it names no server: {body}"
    );
    assert_inside_the_schema(&body, "the join answer");

    // a second server of the same cluster: its code names ITS id, not the first one's
    let other = scalar(&built, "SELECT '{db_server_id}'::text").await;
    assert_ne!(other, server_id);
    let second = call(
        &built,
        Some(Who::Owner),
        "POST",
        "/api/clusters/{cluster_id}/servers/{db_server_id}/reconnect-otp",
        Some("{}"),
    )
    .await;
    assert_eq!(second.status, StatusCode::OK, "{}", second.text());
    assert_eq!(second.json()["serverId"].as_str(), Some(other.as_str()));
}
