//! VEZHA-25 wave A, slices A4 and A5 integrated: the independent QA of the protocol endpoint and the read
//! tools (A5). Every test is named for the hole it attacks. A test whose name starts `qa_hole_` PINS a
//! defect the QA found: it asserts today's (wrong) behaviour, says in its comment what to flip when the
//! defect is fixed, and keeps the suite green. The tests that guard a property that holds are named
//! `qa_a5_*`. The database tier is `#[ignore]` (it needs a disposable Postgres, see TESTING.md); the plain
//! tier (`qa_a5_plain_*`) needs nothing. No test reads or asserts a value or a delta of a process-global
//! counter: every world has its own database, state and limiters.

use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use bytes::Bytes;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::fake_agent::fs_commands::{SECRET, TREE};
use crate::fake_agent::{
    AgentScript, FakeAgent, FsScript, Ingress, Received, default_hello, sign_hello,
};
use crate::http_harness::{HttpResponse, TestRequest, next_client_ip};
use crate::mcp::tools::fs as fstools;
use crate::mcp::tools::{Args, Kind};
use crate::mcp_store_tests::World;
use crate::proto::v1 as grpc;
use prost::Message as _;

const SECRET_HEX: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

// ---------------------------------------------------------------------------------------------
// the rig: one world, one real ingress, one fake agent, one token with a read grant
// ---------------------------------------------------------------------------------------------

struct Rig {
    world: World,
    _ingress: Ingress,
    agent: FakeAgent,
    token: String,
    token_id: Uuid,
}

impl Rig {
    async fn new() -> Rig {
        Self::with(&[]).await
    }

    async fn with(config: &[(&str, &str)]) -> Rig {
        let mut all = vec![("MCP_ENABLED", "1")];
        all.extend_from_slice(config);
        let world = World::create_with(&all).await;
        Self::over(world).await
    }

    /// The rig over a world that is already built (one a test gave its own pool).
    async fn over(world: World) -> Rig {
        let ingress = Ingress::start(&world.app.state).await;
        let mut hello = default_hello(world.server);
        hello.capabilities = vec!["mcp_fs_v1".to_string()];
        hello.agent_version = "0.9.0".to_string();
        let nonce = Uuid::new_v4().simple().to_string();
        let hello = sign_hello(hello, SECRET_HEX, &nonce, crate::datetime::unix_now());
        let agent = FakeAgent::connect_as(&ingress, hello, AgentScript::Fs(FsScript::Magic)).await;
        let (generated, token_id) = world.mint(&world.admin, &[world.server]).await;
        Rig {
            token: generated.expose().to_string(),
            world,
            _ingress: ingress,
            agent,
            token_id,
        }
    }

    fn base(&self) -> TestRequest {
        TestRequest::new("POST", "/mcp")
            .bearer(&self.token)
            .client_ip(&next_client_ip())
    }

    async fn send(&self, request: TestRequest) -> HttpResponse {
        self.world.app.fetch(request).await
    }

    async fn raw(&self, body: &str) -> HttpResponse {
        self.send(self.base().json_body(body)).await
    }

    async fn rpc(&self, method: &str, params: Value) -> HttpResponse {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        self.raw(&body.to_string()).await
    }

    async fn call(&self, tool: &str, arguments: Value) -> HttpResponse {
        self.rpc("tools/call", json!({"name": tool, "arguments": arguments}))
            .await
    }

    async fn read(&self, path: &str) -> HttpResponse {
        self.call(
            "read_file",
            json!({"server_id": self.world.server, "path": path}),
        )
        .await
    }

    async fn list(&self, path: &str) -> HttpResponse {
        self.call(
            "list_directory",
            json!({"server_id": self.world.server, "path": path}),
        )
        .await
    }

    /// The commands of the file family the agent has been sent (after a moment for its log).
    async fn fs_commands(&self) -> Vec<(i32, BTreeMapString)> {
        tokio::time::sleep(Duration::from_millis(250)).await;
        self.agent
            .received()
            .into_iter()
            .filter_map(|r| match r {
                Received::Command {
                    command_type,
                    params,
                    ..
                } if (35..=38).contains(&command_type) => Some((command_type, params)),
                _ => None,
            })
            .collect()
    }

    async fn rows(&self) -> Vec<Value> {
        call_rows(&self.world).await
    }

    fn in_flight(&self) -> usize {
        self.world.app.state.mcp.reads.in_flight(self.world.server)
    }

    /// Waits until a call has its `started` row: it passed the decision and its command is on the way to the
    /// agent. With the agent parked (`FakeAgent::stop_reading`) that is a state the test can hold for as long
    /// as it needs, instead of a fixed `sleep` that a loaded host can lose. The 60 s bound matters only when
    /// no call ever starts (a failure).
    async fn wait_for_started_row(&self) {
        tokio::time::timeout(Duration::from_secs(60), async {
            while !self.rows().await.iter().any(|r| r["status"] == "started") {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("no call ever got its `started` row");
    }

    /// Waits (bounded, 60 s, only a failure waits that long) until no row is left `started`.
    async fn wait_for_no_started_row(&self) {
        let _ = tokio::time::timeout(Duration::from_secs(60), async {
            while self.rows().await.iter().any(|r| r["status"] == "started") {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
    }
}

type BTreeMapString = std::collections::BTreeMap<String, String>;

async fn call_rows(world: &World) -> Vec<Value> {
    world
        .client
        .query(
            "SELECT metadata::text AS meta FROM audit_log WHERE action = 'McpCall' \
              ORDER BY created_at, id",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| serde_json::from_str(&row.get::<_, String>("meta")).unwrap())
        .collect()
}

fn result_of(response: &HttpResponse) -> Value {
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    let json = response.json();
    assert!(json.get("error").is_none(), "a JSON-RPC error: {json}");
    json["result"].clone()
}

fn structured(response: &HttpResponse) -> Value {
    result_of(response)["structuredContent"].clone()
}

fn is_tool_error(response: &HttpResponse) -> bool {
    response.status == StatusCode::OK && result_of(response)["isError"] == true
}

fn tool_error_code(response: &HttpResponse) -> String {
    structured(response)["error"]["code"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

fn sha(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn tree_bytes(path: &str) -> Vec<u8> {
    TREE.iter()
        .find(|n| n.path == path)
        .map(|n| n.bytes.to_vec())
        .unwrap()
}

const PING: &str = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;

// ---------------------------------------------------------------------------------------------
// protocol conformance
// ---------------------------------------------------------------------------------------------

/// initialize / ping / tools/list / tools/call in the three legacy revisions, and the same family in the
/// modern one: the shapes, the negotiated version, no session, `no-store`, the modern header rules.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a5_four_eras_initialize_ping_tools_list_and_tools_call_shapes() {
    let rig = Rig::new().await;
    for version in ["2025-11-25", "2025-06-18", "2025-03-26"] {
        let body = json!({"jsonrpc":"2.0","id":"i","method":"initialize",
            "params":{"protocolVersion": version, "capabilities": {}, "clientInfo": {"name":"qa","version":"1"}}});
        let init = rig.raw(&body.to_string()).await;
        assert_eq!(result_of(&init)["protocolVersion"], version);
        assert_eq!(init.json()["id"], "i");
        assert!(
            init.header("mcp-session-id").is_none(),
            "{version}: no session"
        );
        assert_eq!(init.header("cache-control"), Some("no-store"));
        // the era is told by the header on every other request
        let with = |method: &str, params: Value| {
            let body = json!({"jsonrpc":"2.0","id":7,"method":method,"params":params});
            rig.base()
                .header("mcp-protocol-version", version)
                .json_body(&body.to_string())
        };
        let ping = rig.send(with("ping", json!({}))).await;
        assert_eq!(result_of(&ping), json!({}), "{version}");
        let list = result_of(&rig.send(with("tools/list", json!({}))).await);
        let names: Vec<&str> = list["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            ["list_servers", "list_directory", "stat_path", "read_file"]
        );
        assert!(list.get("ttlMs").is_none() && list.get("resultType").is_none());
        let call = rig
            .send(with("tools/call", json!({"name":"list_servers"})))
            .await;
        let result = result_of(&call);
        assert_eq!(result["isError"], false);
        assert_eq!(result["structuredContent"]["kind"], "servers");
        // the text block is the same JSON as the structured body
        let text: Value =
            serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(text, result["structuredContent"]);
    }
    // an initialize of a version nobody serves is answered with the newest legacy one, never an error
    for odd in [json!("2024-11-05"), json!(""), json!("2026-07-28")] {
        let body =
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion": odd}});
        assert_eq!(
            result_of(&rig.raw(&body.to_string()).await)["protocolVersion"],
            "2025-11-25"
        );
    }
    let no_version = rig
        .raw(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":5}}"#)
        .await;
    assert_eq!(no_version.json()["error"]["code"], -32602);
    // a version that is no revision, on any other method
    let unsupported = rig
        .send(
            rig.base()
                .header("mcp-protocol-version", "2024-11-05")
                .json_body(PING),
        )
        .await;
    assert_eq!(unsupported.status, StatusCode::BAD_REQUEST);
    assert_eq!(unsupported.json()["error"]["code"], -32022);
    assert_eq!(
        unsupported.json()["error"]["data"]["supported"],
        json!(["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26"])
    );
    // two version headers are malformed
    let twice = rig
        .send(
            rig.base()
                .header("mcp-protocol-version", "2025-06-18")
                .header("mcp-protocol-version", "2025-06-18")
                .json_body(PING),
        )
        .await;
    assert_eq!(twice.status, StatusCode::BAD_REQUEST);
    assert_eq!(twice.json()["error"]["code"], -32020);

    // the modern revision: the header, the method and the metadata must agree
    let meta = json!({"io.modelcontextprotocol/protocolVersion": "2026-07-28"});
    let modern = |method: &str, params: Value, name: Option<&str>| {
        let mut params = params;
        params["_meta"] = meta.clone();
        let body = json!({"jsonrpc":"2.0","id":3,"method":method,"params":params});
        let mut request = rig
            .base()
            .header("mcp-protocol-version", "2026-07-28")
            .header("mcp-method", method)
            .json_body(&body.to_string());
        if let Some(name) = name {
            request = request.header("mcp-name", name);
        }
        request
    };
    let discover = result_of(&rig.send(modern("server/discover", json!({}), None)).await);
    assert_eq!(discover["resultType"], "complete");
    assert_eq!(discover["supportedVersions"].as_array().unwrap().len(), 4);
    let list = result_of(&rig.send(modern("tools/list", json!({}), None)).await);
    assert_eq!(
        (list["ttlMs"].as_u64(), list["cacheScope"].as_str()),
        (Some(0), Some("private"))
    );
    let call = result_of(
        &rig.send(modern(
            "tools/call",
            json!({"name":"list_servers"}),
            Some("list_servers"),
        ))
        .await,
    );
    assert_eq!(call["resultType"], "complete");
    // the base64 form of the name header is accepted
    let b64 = result_of(
        &rig.send(modern(
            "tools/call",
            json!({"name":"list_servers"}),
            Some("=?base64?bGlzdF9zZXJ2ZXJz?="),
        ))
        .await,
    );
    assert_eq!(b64["isError"], false);
    // there is no ping in the modern revision
    let ping = rig.send(modern("ping", json!({}), None)).await;
    assert_eq!(ping.status, StatusCode::NOT_FOUND);
    assert_eq!(ping.json()["error"]["code"], -32601);
    // header faults: a wrong method header, a wrong name header, no name header, a version in the body that
    // is not the header's, no header at all for a body that says it is modern
    let wrong_method = modern("tools/list", json!({}), None).header("mcp-method", "tools/call");
    let missing_name = modern("tools/call", json!({"name":"list_servers"}), None);
    let wrong_name = modern(
        "tools/call",
        json!({"name":"list_servers"}),
        Some("read_file"),
    );
    let body = json!({"jsonrpc":"2.0","id":3,"method":"tools/list",
        "params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-11-25"}}});
    let wrong_meta = rig
        .base()
        .header("mcp-protocol-version", "2026-07-28")
        .header("mcp-method", "tools/list")
        .json_body(&body.to_string());
    let body = json!({"jsonrpc":"2.0","id":3,"method":"tools/list","params":{"_meta":meta}});
    let no_header = rig.base().json_body(&body.to_string());
    for (label, request) in [
        ("two method headers", wrong_method),
        ("no name header", missing_name),
        ("a wrong name header", wrong_name),
        ("a body that is not the header's version", wrong_meta),
        ("a modern body with no version header", no_header),
    ] {
        let answer = rig.send(request).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{label}");
        assert_eq!(answer.json()["error"]["code"], -32020, "{label}");
    }
}

/// Every shape of `id` on a request, and the notification and the batch rules: the id is echoed bit for
/// bit when it is a string or an integer, anything else is refused before a method runs, and nothing that
/// is not a request with an id ever reaches a tool (no row, no command).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a5_ids_notifications_and_batches() {
    let rig = Rig::new().await;
    let big_string = "x".repeat(60_000);
    for id in [
        json!("abc"),
        json!(""),
        json!(0),
        json!(-5),
        json!(i64::MAX),
        json!(u64::MAX),
        json!("é\u{0}\u{1F600}"),
        json!(big_string),
    ] {
        let body = json!({"jsonrpc":"2.0","id":id,"method":"ping"});
        let answer = rig.raw(&body.to_string()).await;
        assert_eq!(answer.status, StatusCode::OK, "{id}");
        assert_eq!(answer.json()["id"], id);
    }
    // not a string or an integer: refused, the error carries a null id
    for id in [
        "null",
        "true",
        "{}",
        "[]",
        "1.5",
        "1.0",
        "1e2",
        "18446744073709551616",
        "-9223372036854775809",
    ] {
        let answer = rig
            .raw(&format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"ping"}}"#))
            .await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "id {id}");
        assert_eq!(answer.json()["error"]["code"], -32600, "id {id}");
    }
    // a duplicate key: the last one wins (the parser's rule), and the answer names it
    let dup = rig
        .raw(r#"{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}"#)
        .await;
    assert_eq!(dup.json()["id"], 2);
    // jsonrpc missing or wrong, a response object, no method, a non-object
    for body in [
        r#"{"id":1,"method":"ping"}"#,
        r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#,
        r#"{"jsonrpc":2.0,"id":1,"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":1,"result":{}}"#,
        r#"{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":"x"}}"#,
        r#"{"jsonrpc":"2.0","id":1}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":5}"#,
        r#""ping""#,
        "5",
        "null",
        "",
        "{",
        "\u{feff}{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}",
        r#"{"jsonrpc":"2.0","id":1,"method":"ping"} trailing"#,
    ] {
        let answer = rig.raw(body).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{body:?}");
        let code = answer.json()["error"]["code"].as_i64().unwrap();
        assert!(code == -32700 || code == -32600, "{body:?}: {code}");
    }
    // params that are not an object
    for params in ["[]", "5", "\"x\"", "true"] {
        let answer = rig
            .raw(&format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"ping","params":{params}}}"#
            ))
            .await;
        assert_eq!(answer.json()["error"]["code"], -32602, "{params}");
    }

    let rows_before = rig.rows().await.len();
    let commands_before = rig.fs_commands().await.len();
    // notifications: 202 and an empty body, whatever the method says
    for method in [
        "notifications/initialized",
        "notifications/cancelled",
        "notifications/anything/at/all",
    ] {
        let answer = rig
            .raw(&format!(
                r#"{{"jsonrpc":"2.0","method":"{method}","params":{{"x":1}}}}"#
            ))
            .await;
        assert_eq!(answer.status, StatusCode::ACCEPTED, "{method}");
        assert!(answer.body.is_empty(), "{method}");
    }
    // a request method sent WITHOUT an id is a notification of nothing: refused, and nothing runs
    for body in [
        json!({"jsonrpc":"2.0","method":"tools/call","params":{"name":"read_file",
            "arguments":{"server_id": rig.world.server, "path": "/var/log/app.log"}}}),
        json!({"jsonrpc":"2.0","method":"tools/call","params":{"name":"list_servers"}}),
        json!({"jsonrpc":"2.0","method":"tools/list"}),
        json!({"jsonrpc":"2.0","method":"ping"}),
    ] {
        let answer = rig.raw(&body.to_string()).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{body}");
    }
    // a `notifications/` method WITH an id is a request for a method that does not exist
    let with_id = rig
        .raw(r#"{"jsonrpc":"2.0","id":9,"method":"notifications/initialized"}"#)
        .await;
    assert_eq!(with_id.json()["error"]["code"], -32601);
    // batches of every kind are refused, every one of their members unrun
    for batch in [
        "[]".to_string(),
        format!("[{PING}]"),
        format!("[{PING},{PING}]"),
        "[1,2,3]".to_string(),
        format!(
            r#"[{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"read_file","arguments":{{"server_id":"{}","path":"/var/log/app.log"}}}}}}]"#,
            rig.world.server
        ),
    ] {
        let answer = rig.raw(&batch).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{batch}");
        assert_eq!(answer.json()["error"]["code"], -32600, "{batch}");
        assert!(answer.json()["id"].is_null());
    }
    assert_eq!(
        rig.rows().await.len(),
        rows_before,
        "nothing of the above wrote a row"
    );
    assert_eq!(
        rig.fs_commands().await.len(),
        commands_before,
        "nothing of the above sent a command"
    );
}

/// Content-Type, Accept and charset variants, after the credential.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a5_content_type_accept_and_charset_variants() {
    let rig = Rig::new().await;
    let with_type = |value: Option<&str>| {
        let mut request = rig
            .base()
            .body_without_content_type(PING.as_bytes().to_vec());
        if let Some(value) = value {
            request = request.header("content-type", value);
        }
        request
    };
    for (value, status) in [
        (None, 415),
        (Some("application/json"), 200),
        (Some("Application/JSON"), 200),
        (Some(" application/json "), 200),
        (Some("application/json; charset=utf-8"), 200),
        (Some("application/json;charset=UTF-16"), 200),
        (Some("application/json ; boundary=x"), 200),
        (Some("text/plain"), 415),
        (Some("text/json"), 415),
        (Some("application/jsonx"), 415),
        (Some("application/problem+json"), 415),
        (Some("application/x-www-form-urlencoded"), 415),
        (Some("multipart/form-data; boundary=x"), 415),
        (Some("application/json, text/plain"), 415),
        (Some(""), 415),
    ] {
        let answer = rig.send(with_type(value)).await;
        assert_eq!(answer.status.as_u16(), status, "{value:?}");
    }
    // two Content-Type lines are no content type
    let twice = rig
        .send(with_type(Some("application/json")).header("content-type", "application/json"))
        .await;
    assert_eq!(twice.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let with_accept = |values: &[&str]| {
        let mut request = rig.base().json_body(PING);
        for value in values {
            request = request.header("accept", value);
        }
        request
    };
    for (values, status) in [
        (vec![], 200),
        (vec!["application/json"], 200),
        (vec!["*/*"], 200),
        (vec!["application/*"], 200),
        (vec!["text/event-stream, application/json"], 200),
        (vec!["text/event-stream", "application/json"], 200),
        (vec!["application/json;q=0.001"], 200),
        (vec!["text/event-stream"], 406),
        (vec!["text/html"], 406),
        (vec!["application"], 406),
        (vec!["application/json;q=0"], 406),
        (vec!["application/json; q=0.0"], 406),
        (vec!["*/*;q=0"], 406),
    ] {
        let answer = rig.send(with_accept(&values)).await;
        assert_eq!(answer.status.as_u16(), status, "{values:?}");
    }
    // the refusals are protocol faults (JSON-RPC), not the platform envelope
    let refused = rig.send(with_accept(&["text/html"])).await;
    assert_eq!(refused.json()["error"]["code"], -32600);
}

/// QA-10 (fixed): `Accept: application/json;Q=0` is a refusal of the type (RFC 9110: parameter names are
/// case-insensitive), and `accepts_json` now reads the name of the parameter without regard to case (and
/// around a blank): each of these spellings is the 406 of `q=0`, and a positive weight in any case is
/// still served.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a5_an_upper_case_q_zero_in_accept_is_read_as_a_refusal() {
    let rig = Rig::new().await;
    for (accept, status) in [
        ("application/json;Q=0", 406),
        ("application/json; Q=0.0", 406),
        ("application/json ; q = 0", 406),
        ("*/*;Q=0.000", 406),
        ("application/json;Q=0, text/html", 406),
        ("application/json;Q=0.5", 200),
        ("application/json;q=1", 200),
        ("text/html, application/json;Q=0.1", 200),
    ] {
        let answer = rig
            .send(rig.base().header("accept", accept).json_body(PING))
            .await;
        assert_eq!(answer.status.as_u16(), status, "{accept}");
    }
}

// ---------------------------------------------------------------------------------------------
// bodies
// ---------------------------------------------------------------------------------------------

fn padded(len: usize) -> Vec<u8> {
    let mut body = PING.as_bytes().to_vec();
    body.resize(len, b' ');
    body
}

fn stream_request(body: Body) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("content-type", "application/json")
        .body(body)
        .unwrap()
}

async fn send_stream(rig: &Rig, body: Body) -> HttpResponse {
    let mut request = stream_request(body);
    request.headers_mut().insert(
        "authorization",
        format!("Bearer {}", rig.token).parse().unwrap(),
    );
    request
        .headers_mut()
        .insert("x-forwarded-for", next_client_ip().parse().unwrap());
    rig.world.app.send(request).await
}

/// The body limit at the exact byte, by every way a body can arrive: a known length (+/- 1), a declared
/// `Content-Length` over the limit (refused before the body is read), and a STREAM with no length (+/- 1,
/// and an endless one that must be cut at the limit, not buffered).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a5_the_body_limit_is_exact_for_every_way_a_body_arrives() {
    let rig = Rig::new().await;
    let limit = 64 * 1024;
    for (len, status) in [
        (limit - 1, 200),
        (limit, 200),
        (limit + 1, 413),
        (limit * 4, 413),
    ] {
        let answer = rig
            .send(rig.base().body("application/json", padded(len)))
            .await;
        assert_eq!(answer.status.as_u16(), status, "known length {len}");
        if status == 413 {
            assert_eq!(answer.json()["error"]["code"], -32600);
        }
    }
    // a declared length over the limit is refused without reading
    let declared = rig
        .send(
            rig.base()
                .header("content-length", "65537")
                .body("application/json", PING.as_bytes().to_vec()),
        )
        .await;
    assert_eq!(declared.status, StatusCode::PAYLOAD_TOO_LARGE);
    // no length at all: the stream is counted
    for (len, status) in [(limit - 1, 200), (limit, 200), (limit + 1, 413)] {
        let body = padded(len);
        let chunks: Vec<Bytes> = body.chunks(1000).map(Bytes::copy_from_slice).collect();
        let answer = send_stream(
            &rig,
            Body::from_stream(futures_util::stream::iter(
                chunks.into_iter().map(Ok::<_, std::io::Error>),
            )),
        )
        .await;
        assert_eq!(answer.status.as_u16(), status, "stream of {len}");
    }
    // an endless stream is cut at the limit
    let endless = futures_util::stream::repeat_with(|| {
        Ok::<_, std::io::Error>(Bytes::from(vec![b' '; 1024]))
    });
    let answer = tokio::time::timeout(
        Duration::from_secs(10),
        send_stream(&rig, Body::from_stream(endless)),
    )
    .await
    .expect("an endless body is refused, not read to its end");
    assert_eq!(answer.status, StatusCode::PAYLOAD_TOO_LARGE);
}

/// QA-9 (fixed): nothing used to time a request BODY out. A holder of a valid token could open a
/// connection, send the head and one byte, and the endpoint waited for the rest for ever (the handler
/// holds no database connection while it waits, so the cost is a socket and a task, not a pool slot). The
/// body now has a deadline, `MCP_BODY_TIMEOUT_SECS` (10 by default; 2 here): measured on the real socket
/// tier, each of twenty stalled bodies is answered 408 (a protocol fault, JSON-RPC `-32600`, with the
/// connection let go) inside the deadline, a body that arrives in time is served, and the endpoint was
/// never blocked for the others.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a5_a_slow_body_is_cut_off_at_its_deadline() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let rig = Rig::with(&[("MCP_BODY_TIMEOUT_SECS", "2")]).await;
    let server = crate::socket_harness::SocketServer::start(rig.world.app.router.clone()).await;
    let started = std::time::Instant::now();
    let mut stalled = Vec::new();
    for _ in 0..20 {
        let mut stream = tokio::net::TcpStream::connect(server.addr()).await.unwrap();
        let head = format!(
            "POST /mcp HTTP/1.1\r\nhost: vezha.test\r\nauthorization: Bearer {}\r\ncontent-type: application/json\r\ncontent-length: 100\r\nx-forwarded-for: {}\r\n\r\n{{",
            rig.token,
            next_client_ip()
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        stalled.push(stream);
    }
    // the endpoint is not blocked for the others while they stall
    assert_eq!(
        rig.send(rig.base().json_body(PING)).await.status,
        StatusCode::OK
    );
    // inside the deadline (2 s) they are still waiting; past it each is answered 408
    for stream in &mut stalled {
        let mut answer = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(8), async {
            let mut chunk = [0u8; 512];
            loop {
                match stream.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        answer.extend_from_slice(&chunk[..n]);
                        if answer.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                }
            }
        })
        .await;
        assert!(read.is_ok(), "a stalled body was never answered");
        let head = String::from_utf8_lossy(&answer);
        assert!(
            head.starts_with("HTTP/1.1 408"),
            "a stalled body was not answered 408: {head}"
        );
    }
    assert!(
        started.elapsed() >= Duration::from_millis(1800),
        "answered before the deadline: {:?}",
        started.elapsed()
    );
    assert_eq!(
        rig.send(rig.base().json_body(PING)).await.status,
        StatusCode::OK
    );
}

// ---------------------------------------------------------------------------------------------
// verbs, Origin, Authorization
// ---------------------------------------------------------------------------------------------

/// With MCP on, every verb but POST is a 405 that names POST, with or without a credential.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a5_other_verbs_are_405_with_allow_post() {
    let rig = Rig::new().await;
    for method in ["GET", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE"] {
        for with_token in [false, true] {
            let mut request = TestRequest::new(method, "/mcp").client_ip(&next_client_ip());
            if with_token {
                request = request.bearer(&rig.token);
            }
            let answer = rig.send(request).await;
            assert_eq!(answer.status, StatusCode::METHOD_NOT_ALLOWED, "{method}");
            assert_eq!(answer.header("allow"), Some("POST"), "{method}");
            assert!(answer.body.is_empty(), "{method}");
        }
    }
    // no SSE stream is offered: a GET asking for one is the same 405
    let stream = rig
        .send(
            TestRequest::new("GET", "/mcp")
                .bearer(&rig.token)
                .header("accept", "text/event-stream"),
        )
        .await;
    assert_eq!(stream.status, StatusCode::METHOD_NOT_ALLOWED);
}

/// The Origin rule of the transport (DNS rebinding), against a configured public URL: exactly the
/// application's origin passes (any case, the default port spelled out), every other spelling is a 403
/// that costs nothing (no row, no credential lookup).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a5_origin_variants() {
    let rig = Rig::with(&[("PUBLIC_BASE_URL", "https://vezha.example.com")]).await;
    let origin = |value: &str| rig.base().header("origin", value).json_body(PING);
    for (value, ok) in [
        ("https://vezha.example.com", true),
        ("https://VEZHA.EXAMPLE.COM", true),
        ("https://vezha.example.com:443", true),
        ("null", false),
        ("", false),
        ("*", false),
        ("http://vezha.example.com", false),
        ("https://vezha.example.com:8443", false),
        ("https://vezha.example.com:80", false),
        ("https://vezha.example.com.", false),
        ("https://vezha.example.com/", false),
        ("https://vezha.example.com/path", false),
        ("https://vezha.example.com.evil.test", false),
        ("https://evil.test", false),
        ("https://xn--vezha-9xa.example.com", false),
        ("https://vezha.example.com@evil.test", false),
        ("https://user@vezha.example.com", false),
        (" https://vezha.example.com", false),
        ("https://vezha.example.com ", false),
        ("https://vezha%2eexample.com", false),
        ("https:/vezha.example.com", false),
        ("//vezha.example.com", false),
        ("file://", false),
        ("chrome-extension://abcdefghijklmnop", false),
    ] {
        let answer = rig.send(origin(value)).await;
        let want = if ok {
            StatusCode::OK
        } else {
            StatusCode::FORBIDDEN
        };
        assert_eq!(answer.status, want, "Origin {value:?}");
        if !ok {
            assert_eq!(answer.json()["error"]["code"], -32600, "Origin {value:?}");
        }
    }
    // two Origin headers are refused whatever they say
    let twice = rig
        .send(
            rig.base()
                .header("origin", "https://vezha.example.com")
                .header("origin", "https://vezha.example.com")
                .json_body(PING),
        )
        .await;
    assert_eq!(twice.status, StatusCode::FORBIDDEN);
    // a refused Origin is refused BEFORE the credential: a bad token with a bad Origin is the 403 too
    let both = rig
        .send(
            TestRequest::new("POST", "/mcp")
                .bearer("not-a-token")
                .header("origin", "https://evil.test")
                .json_body(PING),
        )
        .await;
    assert_eq!(both.status, StatusCode::FORBIDDEN);
    assert!(
        rig.rows().await.is_empty(),
        "an Origin refusal writes no row"
    );
}

/// The credential is the `Authorization: Bearer` header and nothing else, read the one way.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a5_authorization_variants() {
    let rig = Rig::with(&[("MCP_INVALID_TOKENS_PER_MIN", "10000")]).await;
    let t = rig.token.clone();
    let post = |request: TestRequest| rig.send(request.json_body(PING));
    let bare = || TestRequest::new("POST", "/mcp").client_ip(&next_client_ip());
    for (label, value, ok) in [
        ("exact", format!("Bearer {t}"), true),
        ("lower case scheme", format!("bearer {t}"), true),
        ("upper case scheme", format!("BEARER {t}"), true),
        ("two spaces", format!("Bearer  {t}"), true),
        ("a tab", format!("Bearer\t{t}"), false),
        ("a trailing blank", format!("Bearer {t} "), false),
        ("a leading blank", format!(" Bearer {t}"), false),
        ("another scheme", format!("Basic {t}"), false),
        ("the bare token", t.clone(), false),
        ("two tokens", format!("Bearer {t}, Bearer {t}"), false),
        ("the token in quotes", format!("Bearer \"{t}\""), false),
        ("an empty bearer", "Bearer ".to_string(), false),
        ("no space", format!("Bearer{t}"), false),
        (
            "a truncated token",
            format!("Bearer {}", &t[..t.len() - 1]),
            false,
        ),
        ("an extended token", format!("Bearer {t}A"), false),
        (
            "an upper-cased token",
            format!("Bearer {}", t.to_uppercase()),
            false,
        ),
    ] {
        let answer = post(bare().header("authorization", &value)).await;
        assert_eq!(
            answer.status == StatusCode::OK,
            ok,
            "{label}: {}",
            answer.text()
        );
        if !ok {
            assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{label}");
            assert!(
                answer
                    .header("www-authenticate")
                    .is_some_and(|v| v.starts_with("Bearer")),
                "{label}"
            );
        }
    }
    // the token anywhere else is no credential
    for (label, request) in [
        (
            "query access_token",
            TestRequest::new("POST", &format!("/mcp?access_token={t}")),
        ),
        (
            "query token",
            TestRequest::new("POST", &format!("/mcp?token={t}")),
        ),
        (
            "auth_token cookie",
            TestRequest::new("POST", "/mcp").cookie("auth_token", &t),
        ),
        (
            "a cookie of any name",
            TestRequest::new("POST", "/mcp").cookie("mcp_token", &t),
        ),
        (
            "x-api-key",
            TestRequest::new("POST", "/mcp").header("x-api-key", &t),
        ),
        (
            "x-mcp-token",
            TestRequest::new("POST", "/mcp").header("x-mcp-token", &t),
        ),
        (
            "proxy-authorization",
            TestRequest::new("POST", "/mcp").header("proxy-authorization", &format!("Bearer {t}")),
        ),
    ] {
        let answer = post(request.client_ip(&next_client_ip())).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{label}");
    }
    // two Authorization headers: the FIRST one is read (a proxy that reads the last would disagree)
    let first_good = post(
        bare()
            .header("authorization", &format!("Bearer {t}"))
            .header("authorization", "Bearer garbage"),
    )
    .await;
    let first_bad = post(
        bare()
            .header("authorization", "Bearer garbage")
            .header("authorization", &format!("Bearer {t}")),
    )
    .await;
    assert_eq!(
        (first_good.status.as_u16(), first_bad.status.as_u16()),
        (200, 401),
        "the first Authorization line decides"
    );
    // every refusal of the credential is the same answer, byte for byte
    let a = post(bare().header(
        "authorization",
        "Bearer vzm_000000000000000000000000000000000000000000000000",
    ))
    .await;
    let b = post(bare()).await;
    let c = post(bare().header("authorization", "Bearer x")).await;
    assert_eq!((a.status, &a.body), (b.status, &b.body));
    assert_eq!((b.status, &b.body), (c.status, &c.body));
}

// ---------------------------------------------------------------------------------------------
// MCP off: the bare 404
// ---------------------------------------------------------------------------------------------

/// With `MCP_ENABLED` unset EVERY method and every spelling of the path is the answer an unknown path
/// gets (status, headers and body byte for byte, no `Allow`), and the credential is not even looked at.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a5_with_mcp_off_every_method_and_path_is_the_bare_404_of_an_unknown_path() {
    let world = World::create_with(&[]).await;
    let (token, _) = world.mint(&world.admin, &[world.server]).await;
    let methods = [
        "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE",
    ];
    // (path under test, the unknown path of the same shape it must be indistinguishable from)
    let pairs = [
        ("/mcp", "/mcp/no-such-path"),
        ("/mcp/", "/mcp/no-such-path"),
        ("/mcp/x", "/mcp/no-such-path"),
        ("/mcp/x/y/z", "/mcp/no-such-path"),
        ("/mcp?a=b", "/mcp/no-such-path"),
        ("/mcp?a=b&access_token=x", "/mcp/no-such-path"),
        ("/mcp/.", "/mcp/no-such-path"),
        ("//mcp", "//mcq"),
        ("/mcp//", "/mcp/no-such-path"),
        ("/MCP", "/MCQ"),
        ("/%6dcp", "/%6dcq"),
        ("/mcp%2f", "/mcq%2f"),
        ("/mcp;a=b", "/mcq;a=b"),
    ];
    let reference = |method: &'static str, path: &'static str| {
        let world = &world;
        async move {
            world
                .app
                .fetch(TestRequest::new(method, path).client_ip(&next_client_ip()))
                .await
        }
    };
    let comparable = |response: &HttpResponse| {
        let mut headers: Vec<(String, String)> = response
            .headers
            .iter()
            .filter(|(name, _)| name.as_str() != "date")
            .map(|(n, v)| (n.to_string(), v.to_str().unwrap_or("?").to_string()))
            .collect();
        headers.sort();
        (response.status, headers, response.body.clone())
    };
    for method in methods {
        for (path, unknown) in pairs {
            for credential in [false, true] {
                let mut request = TestRequest::new(method, path).client_ip(&next_client_ip());
                if credential {
                    request = request.bearer(token.expose());
                }
                let got = world.app.fetch(request).await;
                assert!(
                    !(path.starts_with("/mcp")
                        && !path.starts_with("/mcp;")
                        && !path.starts_with("/mcp%"))
                        || got.header("allow").is_none(),
                    "{method} {path}: an Allow header names the route"
                );
                let want = reference(method, unknown).await;
                // the bare 404 of the internal root is the reference for the /mcp paths; the paths that do not
                // reach the route (a different spelling) are what any unknown path of their shape is
                if path.starts_with("/mcp")
                    && !path.starts_with("/mcp;")
                    && !path.starts_with("/mcp%")
                {
                    assert_eq!(got.status, StatusCode::NOT_FOUND, "{method} {path}");
                    assert!(got.body.is_empty() || method == "HEAD", "{method} {path}");
                }
                assert_eq!(
                    comparable(&got),
                    comparable(&want),
                    "{method} {path} (credential: {credential}) differs from {method} {unknown}"
                );
            }
        }
    }
    // the credential was never looked at: the token's own bucket does not exist, no row was written
    assert_eq!(world.app.state.mcp.tokens.tracked(), 0);
    assert_eq!(world.app.state.mcp.negative.failures(), 0);
    assert_eq!(call_rows(&world).await.len(), 0);
}

// ---------------------------------------------------------------------------------------------
// limits
// ---------------------------------------------------------------------------------------------

/// The per-token limit answers 429 with `Retry-After`, per token, and a flood of garbage credentials
/// creates no state: the token table holds the tokens that exist and nothing an attacker chose.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a5_per_token_limit_and_no_state_for_garbage_keys() {
    let rig = Rig::with(&[
        ("MCP_CALLS_PER_MIN", "5"),
        ("MCP_INVALID_TOKENS_PER_MIN", "100000"),
    ])
    .await;
    let mut statuses = Vec::new();
    for _ in 0..7 {
        statuses.push(rig.send(rig.base().json_body(PING)).await);
    }
    assert!(statuses[..5].iter().all(|r| r.status == StatusCode::OK));
    for limited in &statuses[5..] {
        assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
        assert!(
            limited
                .header("retry-after")
                .and_then(|v| v.parse::<u64>().ok())
                .is_some_and(|s| s >= 1),
            "Retry-After"
        );
    }
    // another token of the same user is not limited by this one's bucket
    let (other, _) = rig.world.mint(&rig.world.admin, &[rig.world.server]).await;
    let ok = rig
        .send(
            TestRequest::new("POST", "/mcp")
                .bearer(other.expose())
                .client_ip(&next_client_ip())
                .json_body(PING),
        )
        .await;
    assert_eq!(ok.status, StatusCode::OK);
    // 400 well-formed tokens nobody minted, and 100 that are not even shaped like one
    let before = rig.world.app.state.mcp.tokens.tracked();
    for i in 0..400 {
        let fake = format!("vzm_{:06}{:043}", i, i);
        let answer = rig
            .send(
                TestRequest::new("POST", "/mcp")
                    .bearer(&fake)
                    .client_ip(&next_client_ip())
                    .json_body(PING),
            )
            .await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    }
    for i in 0..100 {
        let answer = rig
            .send(
                TestRequest::new("POST", "/mcp")
                    .bearer(&format!("garbage-{i}"))
                    .client_ip(&next_client_ip())
                    .json_body(PING),
            )
            .await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(
        rig.world.app.state.mcp.tokens.tracked(),
        before,
        "an attacker's credential must not become a key of the limiter"
    );
    let rows = rig.rows().await;
    assert!(
        rows.iter()
            .all(|r| r["tokenId"] == rig.token_id.to_string()),
        "a row for a credential that is no token: {rows:?}"
    );
    assert!(
        rows.len() <= 1,
        "the limited calls of one token are one row a minute: {} rows",
        rows.len()
    );
}

/// QA-3 (fixed): the brake on invalid credentials used to be one GLOBAL bucket every caller shared, checked
/// before the lookup, so an anonymous caller sending garbage faster than the braked rate locked every
/// tenant's VALID tokens out of `/mcp` with 429. The brake is now for credentials that FAIL: counted per
/// source (and for the whole process at ten times the budget), applied only to a credential this process
/// has not seen valid, while a token that exists is charged to its own bucket and nothing else. Here
/// (budget 5 a minute, one braked lookup a second) a flood of malformed and well-formed unknown tokens from
/// ONE address brakes THAT address's garbage (429 with `Retry-After`), and a valid token is served at once:
/// from the flooding address itself, from another address, and a FRESH token (never seen by the process)
/// from another address. Garbage from many addresses that stay under their own budget does not brake
/// anybody either.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a5_a_flood_of_garbage_credentials_does_not_lock_valid_tokens_out() {
    let rig = Rig::with(&[
        ("MCP_INVALID_TOKENS_PER_MIN", "5"),
        ("MCP_BRAKED_LOOKUPS_PER_SEC", "1"),
    ])
    .await;
    // the token is seen valid once (from its own address), which is what exempts it from the brake
    assert_eq!(
        rig.send(rig.base().json_body(PING)).await.status,
        StatusCode::OK
    );
    let flooder = next_client_ip();
    let garbage = |i: usize| {
        // alternately malformed and well-formed unknown tokens
        let credential = if i.is_multiple_of(2) {
            format!("garbage-{i}")
        } else {
            format!("vzm_{:0>49}", format!("x{i}-flood_{i}"))
        };
        TestRequest::new("POST", "/mcp")
            .bearer(&credential)
            .client_ip(&flooder)
            .json_body(PING)
    };
    // five failures spend the budget of the address (malformed ones count too), then a burst of
    // well-formed unknown tokens at once: one braked lookup a second passes, the rest are 429
    for i in (0..10).step_by(2) {
        assert_eq!(rig.send(garbage(i)).await.status, StatusCode::UNAUTHORIZED);
    }
    let burst = futures_util::future::join_all((0..8).map(|n| rig.send(garbage(2 * n + 1)))).await;
    let braked = burst
        .iter()
        .filter(|answer| answer.status == StatusCode::TOO_MANY_REQUESTS)
        .count();
    assert!(
        burst.iter().all(|answer| answer.status != StatusCode::OK),
        "a garbage credential was served"
    );
    assert!(braked >= 4, "the flood was not braked ({braked} of 8)");
    assert!(
        burst
            .iter()
            .filter(|answer| answer.status == StatusCode::TOO_MANY_REQUESTS)
            .all(|answer| answer.header("retry-after").is_some())
    );
    // the valid token: from the flooder's own address, from another one, and a fresh one from another
    for _ in 0..3 {
        let from_flooder = rig
            .send(
                TestRequest::new("POST", "/mcp")
                    .bearer(&rig.token)
                    .client_ip(&flooder)
                    .json_body(PING),
            )
            .await;
        assert_eq!(
            from_flooder.status,
            StatusCode::OK,
            "a valid token was braked with the flood of its own address: {}",
            from_flooder.text()
        );
        assert_eq!(
            rig.send(rig.base().json_body(PING)).await.status,
            StatusCode::OK
        );
    }
    let (fresh, _) = rig.world.mint(&rig.world.admin, &[rig.world.server]).await;
    let first_use = rig
        .send(
            TestRequest::new("POST", "/mcp")
                .bearer(fresh.expose())
                .client_ip(&next_client_ip())
                .json_body(PING),
        )
        .await;
    assert_eq!(
        first_use.status,
        StatusCode::OK,
        "a token the process had not seen was refused for another address's flood"
    );
    // and the garbage of many addresses, each under its own budget, brakes nobody
    for i in 0..12 {
        let _ = rig
            .send(
                TestRequest::new("POST", "/mcp")
                    .bearer(&format!("garbage-{i}"))
                    .client_ip(&next_client_ip())
                    .json_body(PING),
            )
            .await;
    }
    let stranger = rig
        .send(
            TestRequest::new("POST", "/mcp")
                .bearer(&format!("vzm_{:0>49}", "not-a-token"))
                .client_ip(&next_client_ip())
                .json_body(PING),
        )
        .await;
    assert_eq!(
        stranger.status,
        StatusCode::UNAUTHORIZED,
        "an address under its own budget was braked"
    );
}

/// QA-5 (fixed): the per-cluster DAILY ceiling used to be charged BEFORE the arguments were looked at, so
/// calls that do nothing (invalid arguments, a server the token has no grant on) spent it: one token with a
/// read grant could use up the whole ceiling of its cluster in an afternoon, and every other token of the
/// cluster then got 429 until midnight UTC. It is now charged by the calls that reach the agent (the last
/// step before the intent row) and by a listing (which writes its own row). With a ceiling of 3: calls
/// refused for their arguments, for an unknown or foreign server, for an unknown tool or by a limit of the
/// token spend nothing, ANOTHER token's valid reads are served up to the ceiling and the next is the 429,
/// and once it is spent an invalid call still gets its own refusal (not a 429).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a5_calls_that_do_nothing_do_not_spend_the_daily_ceiling_of_the_cluster() {
    let rig = Rig::with(&[("MCP_DAILY_CALLS_PER_CLUSTER", "3")]).await;
    for _ in 0..4 {
        // missing server_id: invalid arguments, nothing performed
        let answer = rig
            .call("read_file", json!({"path": "/var/log/app.log"}))
            .await;
        assert_eq!(answer.json()["error"]["code"], -32602);
        // a server of another cluster answers like an unknown one
        let foreign = rig
            .call(
                "read_file",
                json!({"server_id": rig.world.other_server, "path": "/var/log/app.log"}),
            )
            .await;
        assert!(is_tool_error(&foreign), "{}", foreign.text());
        // an unknown tool
        let unknown = rig.call("no_such_tool", json!({})).await;
        assert_eq!(unknown.json()["error"]["code"], -32602);
    }
    let (other, _) = rig.world.mint(&rig.world.admin, &[rig.world.server]).await;
    let read_as = |token: &str| {
        let body = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
            "name":"read_file",
            "arguments":{"server_id": rig.world.server, "path":"/var/log/app.log"}}})
        .to_string();
        TestRequest::new("POST", "/mcp")
            .bearer(token)
            .client_ip(&next_client_ip())
            .json_body(&body)
    };
    for n in 0..3 {
        let valid = rig.send(read_as(other.expose())).await;
        assert_eq!(valid.status, StatusCode::OK, "read {n}: {}", valid.text());
        assert!(!is_tool_error(&valid), "read {n}: {}", valid.text());
    }
    let over = rig.send(read_as(other.expose())).await;
    assert_eq!(over.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(over.header("retry-after").is_some());
    // spent: an invalid call still gets its own refusal, and the protocol calls are not charged
    let invalid = rig
        .call("read_file", json!({"path": "/var/log/app.log"}))
        .await;
    assert_eq!(invalid.json()["error"]["code"], -32602);
    assert_eq!(
        rig.rpc("tools/list", json!({})).await.status,
        StatusCode::OK
    );
}

// ---------------------------------------------------------------------------------------------
// busy slots, the audit of every outcome
// ---------------------------------------------------------------------------------------------

/// The per-server slot is given back on EVERY exit: an agent that never answers (the tool timeout), a
/// client that hangs up in the middle of a call, a call refused by the byte budget, a call whose intent
/// row cannot be written. A leaked slot would be a permanent denial of service of that server. After each
/// the gate is empty and the next call is served.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a5_the_server_slot_is_released_on_every_exit_path() {
    let rig = Rig::with(&[
        ("MCP_READS_PER_SERVER", "1"),
        ("MCP_TOOL_TIMEOUT_SECS", "2"),
    ])
    .await;
    // 1. the agent never answers: the call ends `timeout` after the tool deadline
    let started = std::time::Instant::now();
    let silent = rig.read("/var/log/app.log#silent").await;
    assert_eq!(tool_error_code(&silent), "timeout");
    assert!(started.elapsed() < Duration::from_secs(6));
    assert_eq!(rig.in_flight(), 0, "the slot after a timeout");
    assert!(!is_tool_error(&rig.read("/var/log/app.log").await));
    // 2. the client hangs up while the agent is working: the slot is held until the agent has answered
    //    (the call still runs in its task), then it is free
    //    The agent is parked while the client asks and hangs up (on the call's `started` row, when it holds
    //    its place and is on its way to the agent) and is let go after the `busy` answer: "while the agent is
    //    working" is a state the test holds, not a `sleep(250 ms)` against an agent that answered after 1.2 s.
    rig.agent.stop_reading();
    let hung_up = tokio::select! {
        answer = rig.read("/var/log/app.log") => Some(answer),
        () = rig.wait_for_started_row() => None,
    };
    assert!(hung_up.is_none(), "the client gave up");
    assert_eq!(rig.in_flight(), 1, "a call in progress holds its place");
    let busy = rig.read("/var/log/app.log").await;
    assert_eq!(tool_error_code(&busy), "busy");
    rig.agent.start_reading();
    let mut waited = 0;
    while rig.in_flight() != 0 && waited < 600 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        waited += 1;
    }
    assert_eq!(rig.in_flight(), 0, "the slot after a hang-up");
    assert!(!is_tool_error(&rig.read("/var/log/app.log").await));
    // 3. ten hang-ups in a row leak nothing
    for _ in 0..10 {
        let _ = tokio::time::timeout(
            Duration::from_millis(60),
            rig.read("/var/log/app.log#slow150"),
        )
        .await;
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
    let mut waited = 0;
    while rig.in_flight() != 0 && waited < 100 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        waited += 1;
    }
    assert_eq!(rig.in_flight(), 0, "the slots after ten hang-ups");
    // 4. the intent row cannot be written: the call is refused (503) and the place is given back
    rig.world
        .exec(
            "CREATE OR REPLACE FUNCTION qa_refuse_mcp_rows() RETURNS trigger AS $$ \
             BEGIN IF NEW.action = 'McpCall' THEN RAISE EXCEPTION 'qa: no audit'; END IF; RETURN NEW; END $$ LANGUAGE plpgsql; \
             CREATE TRIGGER qa_refuse_mcp_rows BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION qa_refuse_mcp_rows();",
        )
        .await;
    let refused = rig.read("/var/log/app.log").await;
    assert_eq!(refused.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(rig.in_flight(), 0, "the slot after a refused intent row");
    rig.world
        .exec("DROP TRIGGER qa_refuse_mcp_rows ON audit_log")
        .await;
    // 5. every one of the above left a settled row: nothing stays `started` for good
    // (wait until none is `started` - bounded - instead of a fixed `sleep(500 ms)`: the rows of the hang-ups
    // are finished by tasks of their own, which a loaded host may run later than that; a row that stays
    // `started` for the whole bound is the stuck row the assertion below reports)
    rig.wait_for_no_started_row().await;
    let rows = rig.rows().await;
    assert!(
        rows.iter().all(|r| r["status"] != "started"),
        "a stuck started row: {rows:?}"
    );
    assert!(!is_tool_error(&rig.read("/var/log/app.log").await));
}

/// One audit row per call that is carried out, in every outcome, with no content in it: the row of an ok
/// read has the size and the SHA-256 of what the client got, every other outcome a reason word from the
/// closed set, a listing's row names no entry, nothing of the planted secret is in any row.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a5_one_row_per_performed_call_in_every_outcome_and_no_content_in_any() {
    let rig = Rig::with(&[("MCP_TOOL_TIMEOUT_SECS", "2")]).await;
    let server = rig.world.server;
    // (label, the call, the status the row must say)
    let reads: Vec<(&str, String, &str)> = vec![
        ("ok", "/var/log/app.log".into(), "ok"),
        ("empty file", "/var/log/empty.log".into(), "ok"),
        ("not found", "/var/log/nope.log".into(), "error"),
        ("outside the roots", "/etc/outside.conf".into(), "denied"),
        ("binary as text", "/var/log/binary.bin".into(), "error"),
        (
            "a code of a later contract",
            "/var/log/app.log#bodycode99".into(),
            "error",
        ),
        (
            "a truncated answer",
            "/var/log/app.log#truncated".into(),
            "error",
        ),
        ("a wrong hash", "/var/log/app.log#wronghash".into(), "error"),
        ("too much data", "/var/log/app.log#toomuch".into(), "error"),
        (
            "not the standard base64",
            "/var/log/app.log#urlsafe".into(),
            "error",
        ),
        (
            "an error text nobody knows",
            "/var/log/app.log#unknowntext".into(),
            "error",
        ),
        (
            "a text and a body that disagree",
            "/var/log/app.log#disagrees".into(),
            "denied",
        ),
        (
            "success with an error text",
            "/var/log/app.log#successtext".into(),
            "error",
        ),
        (
            "a denied text",
            "/var/log/app.log#deniedtext".into(),
            "denied",
        ),
        (
            "the agent says busy",
            "/var/log/app.log#refuses10".into(),
            "error",
        ),
        (
            "the agent says timeout",
            "/var/log/app.log#refuses11".into(),
            "error",
        ),
        ("no answer", "/var/log/app.log#silent".into(), "error"),
    ];
    let mut expected_rows = 0;
    for (label, path, status) in &reads {
        let answer = rig.read(path).await;
        expected_rows += 1;
        let rows = rig.rows().await;
        assert_eq!(rows.len(), expected_rows, "{label}: exactly one row more");
        let row = rows.last().unwrap();
        assert_eq!(row["status"], *status, "{label}: {row}");
        assert_eq!(row["tool"], "read_file");
        // the answer of a failed call carries no content either
        if *status != "ok" {
            assert!(!answer.text().contains("login ok"), "{label}");
            assert!(
                row.get("sha256").is_none() && row.get("bytes").is_none(),
                "{label}: {row}"
            );
        }
    }
    // the ok reads: size and hash are those of what the client got
    let ok = rig.read("/var/log/app.log").await;
    expected_rows += 1;
    let body = structured(&ok);
    let file = tree_bytes("/var/log/app.log");
    assert_eq!(body["sha256"], sha(&file));
    let row = rig.rows().await.last().cloned().unwrap();
    assert_eq!(row["bytes"], file.len());
    assert_eq!(row["sha256"], sha(&file));
    assert_eq!(rig.rows().await.len(), expected_rows);
    // a listing and a stat: one row each, and not one entry name in them
    let listing = rig.list("/var/log").await;
    assert!(!is_tool_error(&listing));
    let stat = rig
        .call(
            "stat_path",
            json!({"server_id": server, "path": "/var/log/app.log"}),
        )
        .await;
    assert!(!is_tool_error(&stat));
    let servers = rig.call("list_servers", json!({})).await;
    assert!(!is_tool_error(&servers));
    expected_rows += 3;
    let rows = rig.rows().await;
    assert_eq!(rows.len(), expected_rows);
    let list_row = &rows[rows.len() - 3];
    assert_eq!(list_row["tool"], "list_directory");
    let text = list_row.to_string();
    for name in [
        "app.log",
        "empty.log",
        "binary.bin",
        "evil.log",
        "nginx",
        "big.log",
    ] {
        assert!(
            !text.contains(name),
            "an entry name is in the listing's row: {name}"
        );
    }
    assert_eq!(rows[rows.len() - 1]["tool"], "list_servers");
    assert_eq!(rows[rows.len() - 1]["status"], "ok");
    // the client hangs up in the middle of a call: still exactly one row, finished
    // (the agent is parked until the client has hung up, and the hang-up is on the call's `started` row, not
    // after a fixed 200 ms; the row is waited for until it is finished, not for a fixed 1.8 s)
    rig.agent.stop_reading();
    tokio::select! {
        _ = rig.read("/var/log/app.log") => panic!("the parked agent answered"),
        () = rig.wait_for_started_row() => {}
    }
    rig.agent.start_reading();
    expected_rows += 1;
    rig.wait_for_no_started_row().await;
    let rows = rig.rows().await;
    assert_eq!(rows.len(), expected_rows, "a hang-up leaves one row");
    assert_eq!(rows.last().unwrap()["status"], "ok", "and it is finished");
    // global: no started row, no content, every reason from the closed set
    let reasons: Vec<&str> = fstools::AGENT_CODES
        .iter()
        .map(|(_, word, _, _)| *word)
        .chain([
            "mcp_fs_unknown",
            "agent_bad_response",
            "timeout",
            "agent_unavailable",
        ])
        .collect();
    for row in &rows {
        assert_ne!(row["status"], "started", "{row}");
        let text = row.to_string();
        for planted in [SECRET, "sk_live", "login ok", "last line", "password"] {
            assert!(
                !text.contains(planted),
                "content in a row: {planted}: {text}"
            );
        }
        if let Some(reason) = row.get("reason").and_then(Value::as_str) {
            assert!(
                reasons.contains(&reason),
                "a reason outside the closed set: {reason}"
            );
        }
        let keys: Vec<&str> = row
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        for key in &keys {
            assert!(
                [
                    "tokenId",
                    "tokenName",
                    "tool",
                    "status",
                    "path",
                    "pathFp",
                    "offset",
                    "length",
                    "reason",
                    "bytes",
                    "sha256",
                    "durationMs",
                    "coalesced"
                ]
                .contains(key),
                "an unexpected key in a row: {key}"
            );
        }
    }
    // the log of the agent saw only what was asked
    assert!(rig.fs_commands().await.len() >= reads.len());
}

/// A refused call is a row too, but a flood of them is coalesced (one row a token a minute); a flood
/// of unknown tools does not fill the table.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a5_a_flood_of_refused_calls_writes_one_row_a_minute() {
    let rig = Rig::with(&[("MCP_CALLS_PER_MIN", "100000")]).await;
    for i in 0..60 {
        let _ = rig.call(&format!("no_such_tool_{i}"), json!({})).await;
        let _ = rig.call("read_file", json!({"path": "relative"})).await;
        let _ = rig
            .call(
                "read_file",
                json!({"server_id": Uuid::new_v4(), "path": "/var/log/app.log"}),
            )
            .await;
    }
    let rows = rig.rows().await;
    assert!(
        rows.len() <= 2,
        "{} rows for a flood of refusals",
        rows.len()
    );
    // the name of an unknown tool is the caller's text: it is not stored
    assert!(rows.iter().all(|r| !r.to_string().contains("no_such_tool")));
}

// ---------------------------------------------------------------------------------------------
// the re-check before bytes are handed over
// ---------------------------------------------------------------------------------------------

/// Every fact of the decision is read again after the agent has answered: a call that was authorised when
/// it started, and whose token, role, server or licence changed during the wait, gets no bytes and a
/// `denied` row with no digest. One world, one slow read per variant, the change applied in the middle.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a5_every_fact_is_read_again_before_the_bytes_leave() {
    let mut rig = Rig::with(&[("MCP_TOOL_TIMEOUT_SECS", "20")]).await;
    let (server, cluster, other_cluster) =
        (rig.world.server, rig.world.cluster, rig.world.other_cluster);
    let (admin, owner) = (rig.world.admin.id, rig.world.owner.id);
    let variants: Vec<(&str, String)> = vec![
        (
            "the token is revoked",
            "UPDATE mcp_tokens SET revoked_at = now() WHERE id = '@TOKEN'".into(),
        ),
        (
            "the token expires",
            "UPDATE mcp_tokens SET expires_at = now() - interval '1 second' WHERE id = '@TOKEN'"
                .into(),
        ),
        (
            "the mode goes off",
            format!("UPDATE server_mcp_settings SET mode = 'off' WHERE server_id = '{server}'"),
        ),
        (
            "the grant is deleted",
            "DELETE FROM mcp_token_grants WHERE token_id = '@TOKEN'".into(),
        ),
        (
            "the licence lapses",
            format!("DELETE FROM server_license_assignments WHERE server_id = '{server}'"),
        ),
        (
            "the server is moved to another cluster",
            format!("UPDATE servers SET cluster_id = '{other_cluster}' WHERE id = '{server}'"),
        ),
        (
            "the minting member is demoted",
            format!(
                "UPDATE cluster_members SET role = 'Viewer' WHERE cluster_id = '{cluster}' AND user_id = '{admin}'"
            ),
        ),
        (
            "the minting member is removed",
            format!(
                "DELETE FROM cluster_members WHERE cluster_id = '{cluster}' AND user_id = '{admin}'"
            ),
        ),
        (
            "the minting user is blocked",
            format!("UPDATE app_users SET blocked_at = now() WHERE id = '{admin}'"),
        ),
        (
            "the minting user is deleted",
            format!("UPDATE app_users SET deleted_at = now() WHERE id = '{admin}'"),
        ),
        (
            "the minting user is paused",
            format!("UPDATE app_users SET platform_paused = TRUE WHERE id = '{admin}'"),
        ),
        (
            "the cluster's owner is deleted",
            format!("UPDATE app_users SET deleted_at = now() WHERE id = '{owner}'"),
        ),
        (
            "the server is paused by the platform",
            format!("UPDATE servers SET platform_paused = TRUE WHERE id = '{server}'"),
        ),
        (
            "the server's identity secret is removed",
            format!("UPDATE servers SET identity_secret = NULL WHERE id = '{server}'"),
        ),
        (
            "the agent's capability is removed",
            format!("UPDATE servers SET agent_capabilities = '{{}}' WHERE id = '{server}'"),
        ),
    ];
    for (label, sql) in variants {
        rig.reset().await;
        let sql = sql.replace("@TOKEN", &rig.token_id.to_string());
        // the agent is parked until the change has landed, which it does on the call's `started` row (the
        // call is on its way to the agent): the change is DURING the wait whatever the load (a fixed
        // `sleep(400 ms)` against an agent that answered after 1.2 s lost to a loaded host on either side)
        rig.agent.stop_reading();
        let call = rig.read("/var/log/app.log");
        let change = async {
            rig.wait_for_started_row().await;
            rig.world.exec(&sql).await;
            rig.agent.start_reading();
        };
        let (answer, ()) = tokio::join!(call, change);
        let text = answer.text();
        assert!(
            !text.contains("login ok") && !text.contains(SECRET),
            "{label}: the bytes left anyway: {text}"
        );
        // either a tool refusal or the platform's 401 for a token that is gone
        assert!(
            is_tool_error(&answer) || answer.status == StatusCode::UNAUTHORIZED,
            "{label}: {} {text}",
            answer.status
        );
        let rows = rig.rows().await;
        let last = rows.last().unwrap_or_else(|| panic!("{label}: no row"));
        assert_ne!(last["status"], "ok", "{label}: {last}");
        assert!(
            last.get("sha256").is_none(),
            "{label}: a digest in a refused call: {last}"
        );
    }
}

/// The re-check fails CLOSED when the database cannot answer: every connection of the pool is taken while a
/// read is in flight, so the re-check cannot read its facts; the bytes are withheld (`unavailable`,
/// retryable) and the row is not `ok`. (Found by the planted failure N10, which survived the dev suite: no
/// test made the database unavailable at that step.)
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a5_the_re_check_fails_closed_when_the_database_cannot_answer() {
    let mut world =
        World::create_with(&[("MCP_ENABLED", "1"), ("MCP_TOOL_TIMEOUT_SECS", "20")]).await;
    // the same database behind an application whose pool gives up after 600 ms (the test process default is 60 s)
    let db = world.app.db.take().expect("the world holds its database");
    let own = crate::PgPool::new(db.url(), "qa-short-pool")
        .await
        .expect("a pool")
        .with_acquire_limit(Duration::from_millis(600));
    world.app = crate::http_harness::TestApp::builder()
        .database(db)
        .business_pool(own)
        .config_value("MCP_ENABLED", "1")
        .config_value("MCP_TOOL_TIMEOUT_SECS", "20")
        .build()
        .await;
    let rig = Rig::over(world).await;
    let pool = rig.world.app.state.business_db.clone();
    // The agent is parked until the pool is taken: the squeeze starts on the call's `started` row (the call is
    // on its way to the agent and holds no connection while it waits) and goes on until EVERY place of the
    // pool is held (its own count, not a `get` that gave up: a fixed `sleep(500 ms)` before it, and a `get`
    // that took more than 300 ms on a loaded host and ended the squeeze early, left a pool that could still
    // answer the re-check). Only then does the agent answer, so the re-check meets a pool with no place.
    rig.agent.stop_reading();
    let call = rig.read("/var/log/app.log");
    let squeeze = async {
        rig.wait_for_started_row().await;
        let mut held = Vec::new();
        tokio::time::timeout(Duration::from_secs(60), async {
            while pool.stats().in_use < pool.stats().max_size {
                if let Ok(guard) = pool.get().await {
                    held.push(guard);
                }
            }
        })
        .await
        .expect("the pool could not be taken");
        rig.agent.start_reading();
        held
    };
    let (answer, held) = tokio::join!(call, squeeze);
    assert!(!held.is_empty(), "the pool was not taken");
    drop(held);
    let text = answer.text();
    assert!(
        !text.contains("login ok") && !text.contains(SECRET),
        "the bytes left while the database could not answer: {text}"
    );
    assert!(is_tool_error(&answer), "{text}");
    assert_eq!(tool_error_code(&answer), "unavailable");
    let rows = rig.rows().await;
    assert_eq!(rows.len(), 1);
    assert_ne!(rows[0]["status"], "ok", "{}", rows[0]);
    assert!(rows[0].get("sha256").is_none());
}

/// QA-4 (fixed): the re-check used to ask "is the call still ALLOWED", not "is it still allowed with the
/// roots that were sent". The cloud roots are read once, before the command is sent, so an Admin who
/// narrowed or emptied the roots of a server while a read was in flight (to stop a leak he has just seen)
/// still saw the bytes of the old root delivered, and the row said `ok`. `recheck` now compares the roots
/// of the snapshot it authorised with against the current ones: when they differ, the bytes leave only if
/// the path is still inside a root of now. Narrowed to another directory and emptied: NO bytes, the tool
/// error `roots_changed`, and the row is `denied` with that reason and no digest. Widened, widened with
/// another directory, and narrowed to the file itself (the path is still inside): served as before, and
/// so is a change that touches no root at all.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a5_roots_narrowed_during_the_wait_stop_the_bytes() {
    let mut rig = Rig::with(&[("MCP_TOOL_TIMEOUT_SECS", "20")]).await;
    for (label, roots, withheld) in [
        ("narrowed to another directory", r#"["/srv"]"#, true),
        ("emptied", "[]", true),
        (
            "narrowed to a sibling file",
            r#"["/var/log/other.log"]"#,
            true,
        ),
        ("widened", r#"["/var"]"#, false),
        (
            "widened with another directory",
            r#"["/var/log", "/srv"]"#,
            false,
        ),
        // (the path of the call is `/var/log/app.log#park`: the suffix is the fake agent's directive, here one
        // no script knows, which is answered as a plain file)
        (
            "narrowed to the file itself",
            r#"["/var/log/app.log#park"]"#,
            false,
        ),
        ("written again, unchanged", r#"["/var/log"]"#, false),
    ] {
        rig.reset().await;
        let server = rig.world.server;
        let sql = format!(
            "UPDATE server_mcp_settings SET roots = '{roots}'::jsonb, updated_at = now() WHERE server_id = '{server}'"
        );
        // parked agent, change on the call's `started` row (see the variants test above)
        rig.agent.stop_reading();
        let call = rig.read("/var/log/app.log#park");
        let change = async {
            rig.wait_for_started_row().await;
            rig.world.exec(&sql).await;
            rig.agent.start_reading();
        };
        let (answer, ()) = tokio::join!(call, change);
        let text = answer.text();
        if withheld {
            assert!(
                is_tool_error(&answer),
                "{label}: the bytes were not withheld: {text}"
            );
            assert_eq!(tool_error_code(&answer), "roots_changed", "{label}");
            assert!(
                !text.contains("login ok") && !text.contains(SECRET),
                "{label}: the bytes left: {text}"
            );
            let rows = rig.rows().await;
            let last = rows.last().expect("a row");
            assert_eq!(last["status"], "denied", "{label}: {last}");
            assert_eq!(last["reason"], "roots_changed", "{label}: {last}");
            assert!(last.get("sha256").is_none(), "{label}: {last}");
        } else {
            assert!(!is_tool_error(&answer), "{label}: {text}");
            assert!(
                structured(&answer)["content"]
                    .as_str()
                    .unwrap()
                    .contains("login ok"),
                "{label}"
            );
        }
    }
}

impl Rig {
    /// Puts every fact of the world back and mints a fresh token for the Admin.
    async fn reset(&mut self) {
        let w = &self.world;
        let (server, cluster) = (w.server, w.cluster);
        w.exec(&format!(
            "UPDATE app_users SET blocked_at = NULL, deleted_at = NULL, platform_paused = FALSE; \
             DELETE FROM cluster_members WHERE cluster_id = '{cluster}' AND user_id IN ('{admin}', '{viewer}'); \
             INSERT INTO cluster_members (cluster_id, user_id, role) VALUES ('{cluster}', '{admin}', 'Admin'), ('{cluster}', '{viewer}', 'Viewer'); \
             UPDATE servers SET cluster_id = '{cluster}', platform_paused = FALSE, identity_secret = decode('{SECRET_HEX}', 'hex'), agent_capabilities = ARRAY['mcp_fs_v1'] WHERE id = '{server}'; \
             INSERT INTO server_mcp_settings (server_id, mode, roots) VALUES ('{server}', 'read', '[\"/var/log\"]'::jsonb) \
               ON CONFLICT (server_id) DO UPDATE SET mode = 'read', roots = '[\"/var/log\"]'::jsonb, full_until = NULL;",
            admin = w.admin.id,
            viewer = w.viewer.id,
        ))
        .await;
        w.licence(server, Some("Total")).await;
        let (generated, id) = w.mint(&w.admin, &[server]).await;
        self.token = generated.expose().to_string();
        self.token_id = id;
        // every call of the variants must find its limits fresh
        let _ = &self.agent;
    }
}

// ---------------------------------------------------------------------------------------------
// what is sent to the agent
// ---------------------------------------------------------------------------------------------

/// The roots that go with a command are bounded however much the database holds (at most 64, each
/// absolute, at most 4096 bytes, no NUL, no repeat), and the paths the backend forwards or refuses are the
/// ones it says: nothing with `..` is sent, a 4096 byte path is.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a5_roots_and_paths_sent_to_the_agent_are_bounded() {
    let rig = Rig::new().await;
    let server = rig.world.server;
    let mut roots: Vec<String> = (0..70).map(|i| format!("/r{i}")).collect();
    roots.insert(0, "relative".into());
    roots.insert(1, "/r0".into());
    roots.insert(2, format!("/{}", "a".repeat(4096)));
    // (a NUL cannot be stored in a jsonb at all: the database refuses it, so no root can hold one)
    roots.insert(3, "".into());
    rig.world
        .exec(&format!(
            "UPDATE server_mcp_settings SET roots = '{}'::jsonb WHERE server_id = '{server}'",
            json!(roots).to_string().replace('\'', "''")
        ))
        .await;
    let _ = rig.read("/r1/file").await;
    let sent = rig.fs_commands().await;
    assert_eq!(sent.len(), 1);
    let request = grpc::FsReadRequest::decode(base64_decode(&sent[0].1["req"]).as_slice()).unwrap();
    assert_eq!(request.roots.len(), 64, "at most 64 roots");
    assert!(
        request
            .roots
            .iter()
            .all(|r| r.starts_with('/') && r.len() <= 4096 && !r.contains('\0'))
    );
    let mut unique = request.roots.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), request.roots.len(), "no repeat");
    assert_eq!(request.path, "/r1/file");

    rig.world
        .exec(&format!(
            "UPDATE server_mcp_settings SET roots = '[\"/var/log\"]'::jsonb WHERE server_id = '{server}'"
        ))
        .await;
    let long_ok = format!("/var/log/{}", "a".repeat(4096 - 9));
    let long_bad = format!("/var/log/{}", "a".repeat(4096 - 8));
    for (path, forwarded) in [
        ("", false),
        ("relative", false),
        ("/var/log/../../etc/shadow", false),
        ("/var/log/..", false),
        ("/..", false),
        ("/var/log/a\0b", false),
        (long_bad.as_str(), false),
        (long_ok.as_str(), true),
        ("/var/log/./app.log", true),
        ("/var/log//app.log", true),
        ("/var/log/%2e%2e/etc", true),
        ("/var/log/...", true),
        ("/var/log/a\\..\\b", true),
    ] {
        let before = rig.fs_commands().await.len();
        let answer = rig.read(path).await;
        let after = rig.fs_commands().await.len();
        assert_eq!(
            after - before,
            usize::from(forwarded),
            "path {:?}: {}",
            &path[..path.len().min(40)],
            answer.text().chars().take(120).collect::<String>()
        );
    }
}

fn base64_decode(text: &str) -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(text)
        .unwrap()
}

/// QA-6, the RESIDUAL that stays: an agent that answers an EMPTY successful body to a LISTING is believed,
/// because an empty directory is a valid empty message that a body cut to nothing on the way cannot be
/// told from (`count 0`, no `next_cursor`). Telling them apart needs a marker the AGENT puts in every
/// listing (a `complete` field of the proto) and `body_required` for a listing: a change of the wire
/// contract of the agent, outside wave A, recorded as such. What IS fixed is the cut MADE HERE: a page
/// whose entries the size cap removes is `truncated` with `capped: true`, never an empty directory
/// (`qa_a5_plain_a_listing_the_size_cap_cut_to_nothing_is_truncated_not_empty`). This test keeps the
/// residual honest: the reads and stats refuse the same answer, the listing believes it.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a5_a_listing_with_an_empty_body_is_an_empty_directory_the_documented_residual() {
    let rig = Rig::new().await;
    let answer = rig.list("/var/log#truncated").await;
    assert!(!is_tool_error(&answer), "{}", answer.text());
    let body = structured(&answer);
    assert_eq!(body["count"], 0);
    assert_eq!(body["truncated"], false);
    // while a truncated READ and STAT are refused
    assert!(is_tool_error(&rig.read("/var/log/app.log#truncated").await));
    let stat = rig
        .call(
            "stat_path",
            json!({"server_id": rig.world.server, "path": "/var/log/app.log#truncated"}),
        )
        .await;
    assert!(is_tool_error(&stat));
}

/// The raw-enum reads (N1): an unknown error code of a later contract is a failure in every position it
/// can come in, and a success never carries one.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a5_an_unknown_error_code_is_a_failure_for_every_tool() {
    let rig = Rig::new().await;
    for (tool, extra) in [
        ("read_file", json!({})),
        ("list_directory", json!({})),
        ("stat_path", json!({})),
    ] {
        for directive in [
            "bodycode99",
            "bodycode-1",
            "bodycode255",
            "refuses99",
            "unknowntext",
        ] {
            let mut args = extra.clone();
            args["server_id"] = json!(rig.world.server);
            args["path"] = json!(format!("/var/log/app.log#{directive}"));
            let answer = rig.call(tool, args).await;
            assert!(
                is_tool_error(&answer),
                "{tool} {directive}: {}",
                answer.text()
            );
            assert!(
                matches!(
                    tool_error_code(&answer).as_str(),
                    "mcp_fs_unknown" | "agent_bad_response"
                ),
                "{tool} {directive}: {}",
                tool_error_code(&answer)
            );
        }
    }
}

// ---------------------------------------------------------------------------------------------
// the plain tier
// ---------------------------------------------------------------------------------------------

fn parse_args(kind: Kind, args: Value) -> Result<Args, &'static str> {
    let map: Map<String, Value> = args.as_object().unwrap().clone();
    Args::parse(kind, Some(&map))
}

/// The argument rules, value by value (no database).
#[test]
fn qa_a5_plain_the_argument_rules_hold_at_every_bound() {
    let server = Uuid::new_v4().to_string();
    let ok = |extra: Value| {
        let mut args = json!({"server_id": server, "path": "/var/log/app.log"});
        for (k, v) in extra.as_object().unwrap() {
            args[k] = v.clone();
        }
        parse_args(Kind::ReadFile, args)
    };
    assert!(ok(json!({})).is_ok());
    for (extra, good) in [
        (json!({"length": 1}), true),
        (json!({"length": 262144}), true),
        (json!({"length": 262145}), false),
        (json!({"length": 0}), false),
        (json!({"length": -1}), false),
        (json!({"length": 10.0}), false),
        (json!({"length": "10"}), false),
        (json!({"length": 65536, "encoding": "base64"}), true),
        (json!({"length": 65537, "encoding": "base64"}), false),
        (json!({"encoding": "BASE64"}), false),
        (json!({"encoding": "utf-8"}), false),
        (json!({"encoding": null}), false),
        (json!({"offset": 0}), true),
        (json!({"offset": u64::MAX}), true),
        (json!({"offset": -1}), false),
        (json!({"offset": 1.5}), false),
        (json!({"extra": 1}), false),
        (json!({"cursor": "x"}), false),
        (json!({"server_id": server.to_uppercase()}), true),
        (json!({"server_id": format!("{{{server}}}")}), false),
        (json!({"server_id": server.replace('-', "")}), false),
        (json!({"server_id": format!(" {server}")}), false),
        (json!({"server_id": 5}), false),
        (json!({"path": "/a/../b"}), false),
        (json!({"path": "/a/.../b"}), true),
    ] {
        assert_eq!(ok(extra.clone()).is_ok(), good, "{extra}");
    }
    // a length over the TEXT cap is only a base64 error once the encoding says base64, whatever the key order
    let args: Map<String, Value> = serde_json::from_str(&format!(
        r#"{{"length": 100000, "encoding": "base64", "server_id": "{server}", "path": "/x"}}"#
    ))
    .unwrap();
    assert!(Args::parse(Kind::ReadFile, Some(&args)).is_err());
    // list: limit and cursor
    let list = |extra: Value| {
        let mut args = json!({"server_id": server, "path": "/var"});
        for (k, v) in extra.as_object().unwrap() {
            args[k] = v.clone();
        }
        parse_args(Kind::ListDirectory, args).is_ok()
    };
    assert!(list(json!({"limit": 1000})));
    assert!(!list(json!({"limit": 1001})));
    assert!(!list(json!({"limit": 0})));
    assert!(list(json!({"cursor": "a".repeat(1024)})));
    assert!(!list(json!({"cursor": "a".repeat(1025)})));
    assert!(!list(json!({"cursor": ""})));
    assert!(!list(json!({"cursor": "a\nb"})));
    assert!(!list(json!({"cursor": "a\u{7f}b"})));
    // list_servers takes nothing
    assert!(Args::parse(Kind::ListServers, None).is_ok());
    assert!(parse_args(Kind::ListServers, json!({"server_id": server})).is_err());
}

/// One text chunk through `shape_read`, as the agent would answer it.
fn shaped_read(data: &[u8], result_cap: usize) -> crate::mcp::tools::Done {
    let message = grpc::FsReadResponse {
        data: data.to_vec(),
        offset: 0,
        eof: true,
        total_size: data.len() as u64,
        sha256: sha(data),
        next_offset: 0,
        ..Default::default()
    };
    let answer = fstools::Answer {
        success: true,
        output: Some(base64_encode(&message.encode_to_vec())),
        error: None,
    };
    fstools::shape_read_within(
        Uuid::nil(),
        "/x",
        fstools::ReadAsk {
            offset: 0,
            length: data.len() as u32,
            base64: false,
        },
        Ok(answer),
        result_cap,
    )
}

/// QA-7 (fixed): a 256 KiB text chunk of control characters is escaped to `\u{1}` (6 bytes of JSON for one
/// byte), and the result carries the content TWICE (the structured body and its text copy), so one call
/// used to be answered with about 3.5 MiB for 256 KiB read, with no cap on the answer. The whole result
/// is now capped at 512 KiB (`RESULT_MAX_BYTES`), escape expansion and both copies counted: the shown
/// text is cut at a character, the answer says `truncated` and `capped`, `bytes` and `sha256` are those of
/// the PREFIX that is shown (so what a client got can still be proved), and `next_offset` continues right
/// after it. The worst cases for the size (control characters, quotes, backslashes, newlines, multi-byte
/// characters) all stay under the cap; plain text that fits is not touched.
#[test]
fn qa_a5_plain_an_escaped_chunk_is_capped_at_the_size_of_the_result() {
    let cap = fstools::RESULT_MAX_BYTES;
    for (label, unit) in [
        ("control characters", vec![0x01u8]),
        ("quotes", b"\"".to_vec()),
        ("backslashes", b"\\".to_vec()),
        ("newlines", b"\n".to_vec()),
        ("tabs", b"\t".to_vec()),
        ("three byte characters", "\u{20ac}".as_bytes().to_vec()),
        ("four byte characters", "\u{1F600}".as_bytes().to_vec()),
        ("plain text", b"a".to_vec()),
    ] {
        let data: Vec<u8> = unit
            .iter()
            .cycle()
            .take(256 * 1024)
            .copied()
            .collect::<Vec<_>>();
        // (cut the cycle at a character boundary: the units are whole characters)
        let data = &data[..data.len() / unit.len() * unit.len()];
        let done = shaped_read(data, cap);
        assert_eq!(done.outcome, crate::mcp::audit::Outcome::Ok, "{label}");
        let size = done.reply.clone().into_result().to_string().len();
        assert!(size <= cap, "{label}: the answer is {size} bytes");
        let body = &done.reply.body;
        let shown = done.bytes.unwrap() as usize;
        if shown < data.len() {
            assert_eq!(body["truncated"], true, "{label}");
            assert_eq!(body["capped"], true, "{label}");
            assert_eq!(body["eof"], false, "{label}");
            assert_eq!(body["next_offset"], shown as u64, "{label}");
            assert_eq!(
                done.sha256.as_deref(),
                Some(sha(&data[..shown]).as_str()),
                "{label}"
            );
            assert_eq!(body["sha256"], sha(&data[..shown]), "{label}");
            assert!(shown > 0, "{label}");
        } else {
            assert!(body.get("capped").is_none(), "{label}");
        }
    }
    // dense control characters are cut well before the end; plain text is cut only by the duplicate (the
    // text copy counts: a 256 KiB chunk of it is 512 KiB, so the last few KiB go to the next chunk), and a
    // chunk of 128 KiB or less is whole
    let control = shaped_read(&vec![0x01u8; 256 * 1024], cap);
    assert!((control.bytes.unwrap() as usize) < 256 * 1024 / 4);
    let plain = shaped_read(&vec![b'a'; 256 * 1024], cap);
    assert!(
        plain.bytes.unwrap() as usize > 240 * 1024,
        "{:?}",
        plain.bytes
    );
    assert_eq!(plain.reply.body["capped"], true);
    let half = shaped_read(&vec![b'a'; 128 * 1024], cap);
    assert_eq!(
        half.bytes,
        Some(128 * 1024),
        "a plain 128 KiB chunk is whole"
    );
    assert_eq!(half.reply.body["eof"], true);
    assert!(half.reply.body.get("capped").is_none());
    // a cap too small for one character is an error, not an empty answer
    let none = shaped_read(&[0x01u8; 64], 1_000);
    assert!(none.reply.is_error, "{:?}", none.reply.body);
}

fn base64_encode(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// QA-8 (fixed): the text a client is shown used to be cleaned of the invisible and bidirectional
/// characters the code listed, but not of every character that is invisible: the invisible math operators
/// (U+2061 to U+2064), the variation selectors and their supplement (U+FE00..FE0F, U+E0100..E01EF, a way
/// to smuggle text past a reader), the Hangul fillers, U+034F and the soft hyphen passed, unflagged. The
/// predicate is now the class `token::is_unsafe_char` (one for names, roots and shown text): every one of
/// these is removed and `sanitized` says so; the control characters are still escaped, not removed; and
/// ordinary text in several scripts, with newlines and tabs, is untouched.
#[test]
fn qa_a5_plain_every_invisible_character_is_neutralised_by_the_sanitiser() {
    for c in [
        '\u{2061}',
        '\u{2062}',
        '\u{2063}',
        '\u{2064}',
        '\u{2065}',
        '\u{FE00}',
        '\u{FE0F}',
        '\u{E0100}',
        '\u{E01EF}',
        '\u{E0001}',
        '\u{E0041}',
        '\u{E007F}',
        '\u{3164}',
        '\u{115F}',
        '\u{1160}',
        '\u{FFA0}',
        '\u{034F}',
        '\u{00AD}',
        '\u{180B}',
        '\u{180E}',
        '\u{17B4}',
        '\u{2028}',
        '\u{2029}',
        '\u{FFF9}',
        '\u{FFF0}',
        '\u{0600}',
        '\u{06DD}',
        '\u{110BD}',
        '\u{1D173}',
    ] {
        let (shown, changed) = fstools::sanitize(&format!("a{c}b"));
        assert!(
            shown == "ab" && changed,
            "U+{:04X} passed the sanitiser: {shown:?}",
            c as u32
        );
        // and in a NAME (one line)
        assert_eq!(fstools::sanitize_line(&format!("a{c}b")), "ab");
    }
    // the controls are escaped, not removed
    for c in ['\u{1b}', '\u{0}', '\u{85}', '\r'] {
        let (shown, changed) = fstools::sanitize(&format!("a{c}b"));
        assert!(
            changed && !shown.contains(c) && shown.contains("\\u{"),
            "U+{:04X}",
            c as u32
        );
    }
    for c in ['\u{202e}', '\u{200b}', '\u{feff}'] {
        let (shown, changed) = fstools::sanitize(&format!("a{c}b"));
        assert!(changed && shown == "ab", "U+{:04X}", c as u32);
    }
    // what is NOT touched
    let text = "plain\tand\nlines, \u{43f}\u{440}\u{438}\u{432}\u{435}\u{442} \u{4f60}\u{597d} caf\u{e9} \u{1F600}";
    assert_eq!(fstools::sanitize(text), (text.to_string(), false));
}

/// QA-4: the re-check of the roots, as a pure function. The same set of roots (in any order, repeated or
/// not) lets the bytes out; a different set lets them out only when the path is inside a root of NOW, by
/// whole components (`/var/log` does not cover `/var/logs`), with `//` and `/./` collapsed and `/` covering
/// everything; no roots of now, an unknown path and a root list that does not parse stop them.
#[test]
fn qa_a5_plain_the_roots_recheck_compares_the_roots_and_the_path() {
    let roots = |list: &[&str]| Some(json!(list).to_string());
    let same = |sent: &[&str], now: &[&str], path: &str| {
        fstools::roots_still_cover(roots(sent).as_deref(), roots(now).as_deref(), Some(path))
    };
    let p = "/var/log/app.log";
    // unchanged: always
    assert!(same(&["/var/log"], &["/var/log"], p));
    assert!(same(&["/var/log", "/etc"], &["/etc", "/var/log"], p));
    assert!(same(&["/var/log"], &["/var/log", "/var/log"], p));
    assert!(
        same(&[], &[], p),
        "no roots then and now: the agent refused it already"
    );
    assert!(fstools::roots_still_cover(None, None, None));
    assert!(fstools::roots_still_cover(
        Some("[\"/a\"]"),
        Some("[\"/a\"]"),
        None
    ));
    // changed, and the path is still inside
    assert!(same(&["/var/log"], &["/var"], p));
    assert!(same(&["/var/log"], &["/"], p));
    assert!(same(&["/var/log"], &["/var/log/app.log"], p));
    assert!(same(&["/var/log"], &["/var/log", "/srv"], p));
    assert!(same(&["/var/log"], &["/var//log/./"], p));
    assert!(same(
        &["/var/log"],
        &["/srv", "/var/log/"],
        "/var//log/./app.log"
    ));
    // changed, and it is not
    assert!(!same(&["/var/log"], &["/srv"], p));
    assert!(!same(&["/var/log"], &[], p));
    assert!(!same(&["/var/log"], &["/var/logs"], p));
    assert!(!same(&["/var/log"], &["/var/log/app.log.1"], p));
    assert!(!same(&["/var/log"], &["/var/log/app"], p));
    assert!(!same(&["/var/log"], &["/var/log/other.log"], p));
    // a path that is not known, or a list that does not parse, is no cover
    assert!(!fstools::roots_still_cover(
        Some("[\"/a\"]"),
        Some("[\"/b\"]"),
        None
    ));
    assert!(!fstools::roots_still_cover(
        Some("[\"/a\"]"),
        Some("not json"),
        Some("/a/x")
    ));
    assert!(!fstools::roots_still_cover(
        Some("[\"/a\"]"),
        None,
        Some("/a/x")
    ));
    // the containment test itself
    let list = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert!(fstools::within_roots(&list(&["/"]), "/anything/at/all"));
    assert!(fstools::within_roots(&list(&["/a/b"]), "/a/b"));
    assert!(!fstools::within_roots(&list(&["/a/b"]), "/a"));
    assert!(!fstools::within_roots(&list(&[]), "/a"));
}

/// QA-6 (the cut made here): a page of entries that the size cap removes ALL of is shown as `truncated`
/// with `capped: true` and no `next_cursor` (the cursor of the agent stands for the end of the whole page,
/// so using it would skip the entries that were cut), never as an empty complete directory; a page that
/// is cut part way keeps its first entries and says the same; a page that fits is untouched and keeps its
/// cursor.
#[test]
fn qa_a5_plain_a_listing_the_size_cap_cut_to_nothing_is_truncated_not_empty() {
    let entry = |name: &str| grpc::FsEntry {
        name: name.to_string(),
        r#type: 1,
        size: 1,
        mtime_unix: 0,
        mode: 0o644,
    };
    let page = grpc::FsListResponse {
        entries: (0..50)
            .map(|i| entry(&format!("file-{i:03}-{}", "x".repeat(40))))
            .collect(),
        next_cursor: "file-049".to_string(),
        ..Default::default()
    };
    let shape = |cap: usize| {
        fstools::shape_list_within(
            Uuid::nil(),
            "/d",
            Ok(fstools::Answer {
                success: true,
                output: Some(base64_encode(&page.encode_to_vec())),
                error: None,
            }),
            cap,
        )
    };
    // fits: untouched, with its cursor
    let whole = shape(fstools::RESULT_MAX_BYTES);
    assert_eq!(whole.reply.body["count"], 50);
    assert_eq!(whole.reply.body["truncated"], true);
    assert_eq!(whole.reply.body["next_cursor"], "file-049");
    assert!(whole.reply.body.get("capped").is_none());
    // no room for even one entry: nothing is listed and it is NOT an empty directory
    let none = shape(8_000);
    assert_eq!(none.outcome, crate::mcp::audit::Outcome::Ok);
    assert_eq!(none.reply.body["count"], 0);
    assert_eq!(none.reply.body["truncated"], true);
    assert_eq!(none.reply.body["capped"], true);
    assert!(none.reply.body.get("next_cursor").is_none());
    // room for some: the first entries, in order, and the same flags
    let some = shape(8_000 + 1_500);
    let count = some.reply.body["count"].as_u64().unwrap();
    assert!(count > 0 && count < 50, "{count}");
    assert_eq!(some.reply.body["capped"], true);
    assert_eq!(some.reply.body["truncated"], true);
    assert!(some.reply.body.get("next_cursor").is_none());
    assert_eq!(some.reply.body["entries"][0]["name"], page.entries[0].name);
    // a truly empty directory is still an empty complete one
    let empty = fstools::shape_list_within(
        Uuid::nil(),
        "/d",
        Ok(fstools::Answer {
            success: true,
            output: None,
            error: None,
        }),
        fstools::RESULT_MAX_BYTES,
    );
    assert_eq!(empty.reply.body["count"], 0);
    assert_eq!(empty.reply.body["truncated"], false);
    // and no page, however large its names, is answered over the cap
    let big = grpc::FsListResponse {
        entries: (0..60)
            .map(|i| entry(&format!("{i}{}", "\"".repeat(4000))))
            .collect(),
        ..Default::default()
    };
    let done = fstools::shape_list_within(
        Uuid::nil(),
        "/d",
        Ok(fstools::Answer {
            success: true,
            output: Some(base64_encode(&big.encode_to_vec())),
            error: None,
        }),
        fstools::RESULT_MAX_BYTES,
    );
    assert!(done.reply.clone().into_result().to_string().len() <= fstools::RESULT_MAX_BYTES);
    assert_eq!(done.reply.body["capped"], true);
}

/// Shaping a listing: a listing cut at an ENTRY boundary (the message of the first two of three entries
/// and no cursor) is complete to the reader, because the cursor is the only sign that there is more. The
/// agent is the authority (it is not an attacker); the transport is what could cut. Recorded, not pinned
/// as a defect of its own (same fix as `qa_hole_a_listing_cut_to_nothing...`).
#[test]
fn qa_a5_plain_a_listing_needs_its_cursor_to_say_there_is_more() {
    let entry = |name: &str| grpc::FsEntry {
        name: name.to_string(),
        r#type: 1,
        size: 1,
        mtime_unix: 0,
        mode: 0o644,
    };
    let full = grpc::FsListResponse {
        entries: vec![entry("a"), entry("b"), entry("c")],
        next_cursor: "c".to_string(),
        ..Default::default()
    };
    let cut = grpc::FsListResponse {
        entries: vec![entry("a"), entry("b")],
        ..Default::default()
    };
    let shape = |m: &grpc::FsListResponse| {
        fstools::shape_list(
            Uuid::nil(),
            "/d",
            Ok(fstools::Answer {
                success: true,
                output: Some(base64_encode(&m.encode_to_vec())),
                error: None,
            }),
        )
    };
    assert_eq!(shape(&full).reply.body["truncated"], true);
    assert_eq!(shape(&cut).reply.body["truncated"], false);
    // an entry name with a separator, a NUL or no name at all fails the whole answer
    for bad in ["", "a/b", "a\0b"] {
        let m = grpc::FsListResponse {
            entries: vec![entry(bad)],
            ..Default::default()
        };
        assert!(shape(&m).reply.is_error, "{bad:?}");
    }
    // more entries than a page, or a control character in the cursor, fails it too
    let many = grpc::FsListResponse {
        entries: (0..1001).map(|i| entry(&format!("f{i}"))).collect(),
        ..Default::default()
    };
    assert!(shape(&many).reply.is_error);
    let bad_cursor = grpc::FsListResponse {
        next_cursor: "a\nb".into(),
        ..Default::default()
    };
    assert!(shape(&bad_cursor).reply.is_error);
}
