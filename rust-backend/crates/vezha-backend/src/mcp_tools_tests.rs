//! `POST /mcp` and the read tools, end to end (VEZHA-25 A5), DATABASE tier: the real router
//! (`build_router`, MCP switched on through the production configuration reader), a real Postgres, the
//! real ingress gRPC server and a fake agent (`fake_agent`, its `FsScript::Magic`: one connected agent
//! plays every case, chosen by a `#directive` on the path). Every test has a database of its own and
//! asserts no value or delta of a process-global counter.
//!
//! Each acceptance criterion of the slice is a named test below; the plain tier
//! (`mcp_protocol_tests`) holds the pure rules (parsing, headers, the reader of the agent's answer).

use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::fake_agent::fs_commands::{BIG_PATH, SECRET, TREE};
use crate::fake_agent::{
    AgentScript, FakeAgent, FsScript, Ingress, Received, default_hello, sign_hello,
};
use crate::http_harness::{HttpResponse, TestRequest, next_client_ip};
use crate::mcp_store_tests::World;
use crate::proto::v1 as grpc;

const SECRET_HEX: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

/// One world, one real ingress, one fake agent connected for the server, and a token with a read grant.
struct Rig {
    world: World,
    /// (held, never read: dropping it stops the ingress the agent is connected to)
    _ingress: Ingress,
    agent: FakeAgent,
    token: String,
    token_id: Uuid,
}

async fn connect(
    world: &World,
    ingress: &Ingress,
    capabilities: &[&str],
    version: &str,
) -> FakeAgent {
    let mut hello = default_hello(world.server);
    hello.capabilities = capabilities.iter().map(|c| c.to_string()).collect();
    hello.agent_version = version.to_string();
    let nonce = Uuid::new_v4().simple().to_string();
    let hello = sign_hello(hello, SECRET_HEX, &nonce, crate::datetime::unix_now());
    FakeAgent::connect_as(ingress, hello, AgentScript::Fs(FsScript::Magic)).await
}

impl Rig {
    async fn new() -> Rig {
        Self::with(&[], &["mcp_fs_v1"], "0.9.0").await
    }

    async fn configured(config: &[(&str, &str)]) -> Rig {
        Self::with(config, &["mcp_fs_v1"], "0.9.0").await
    }

    async fn with(config: &[(&str, &str)], capabilities: &[&str], version: &str) -> Rig {
        let mut all = vec![("MCP_ENABLED", "1")];
        all.extend_from_slice(config);
        let world = World::create_with(&all).await;
        let ingress = Ingress::start(&world.app.state).await;
        let agent = connect(&world, &ingress, capabilities, version).await;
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

    /// A legacy-era JSON-RPC request (no protocol header), with the token.
    async fn rpc(&self, method: &str, params: Value) -> HttpResponse {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        self.send(self.base().json_body(&body.to_string())).await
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

    /// The commands of the file family the agent has received (after a moment for the agent's log to
    /// catch up with a command it has answered).
    async fn fs_commands(&self) -> usize {
        tokio::time::sleep(Duration::from_millis(250)).await;
        self.agent
            .received()
            .iter()
            .filter(|r| matches!(r, Received::Command { command_type, .. } if (35..=38).contains(command_type)))
            .count()
    }

    async fn rows(&self) -> Vec<Row> {
        rows(&self.world).await
    }

    /// Waits until a call of the token `token_id` has its `started` row: it passed the decision and its
    /// command is on the way to the agent. The 60 s bound matters only when the call never starts (a failure).
    async fn wait_for_started_row(&self, token_id: Uuid) {
        let token_id = token_id.to_string();
        tokio::time::timeout(Duration::from_secs(60), async {
            loop {
                if self
                    .rows()
                    .await
                    .iter()
                    .any(|r| r.meta["tokenId"] == token_id && r.meta["status"] == "started")
                {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the call of the token never got its `started` row");
    }
}

struct Row {
    meta: Value,
    resource_type: String,
    resource_id: Option<Uuid>,
    actor_type: String,
    actor_id: Uuid,
}

async fn rows(world: &World) -> Vec<Row> {
    world
        .client
        .query(
            "SELECT metadata::text AS meta, resource_type, resource_id, actor_type, actor_id \
               FROM audit_log WHERE action = 'McpCall' ORDER BY created_at, id",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| Row {
            meta: serde_json::from_str(&row.get::<_, String>("meta")).unwrap(),
            resource_type: row.get("resource_type"),
            resource_id: row.get("resource_id"),
            actor_type: row.get("actor_type"),
            actor_id: row.get("actor_id"),
        })
        .collect()
}

fn result_of(response: &HttpResponse) -> Value {
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    let json = response.json();
    assert!(json.get("error").is_none(), "a JSON-RPC error: {json}");
    json["result"].clone()
}

/// The structured body of a tool result; `is_error` says which kind the test expects.
fn structured(response: &HttpResponse, is_error: bool) -> Value {
    let result = result_of(response);
    assert_eq!(result["isError"], is_error, "{result}");
    result["structuredContent"].clone()
}

fn error_code(response: &HttpResponse) -> String {
    structured(response, true)["error"]["code"]
        .as_str()
        .unwrap()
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

// ---------------------------------------------------------------------------
// protocol conformance
// ---------------------------------------------------------------------------

/// initialize, the initialized notification, ping, tools/list and tools/call in the legacy era, each with
/// the answer the spec describes: ids echoed, JSON, no session, `Cache-Control: no-store`.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn initialize_ping_tools_list_and_tools_call_conform_to_the_protocol() {
    let rig = Rig::new().await;
    let init = rig
        .send(rig.base().json_body(
            &json!({"jsonrpc":"2.0","id":"init-1","method":"initialize","params":{
                "protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}})
            .to_string(),
        ))
        .await;
    assert_eq!(init.status, StatusCode::OK, "{}", init.text());
    assert!(
        init.header("content-type")
            .unwrap()
            .starts_with("application/json")
    );
    assert!(
        init.header("mcp-session-id").is_none(),
        "the server is stateless: no session"
    );
    assert_eq!(init.header("cache-control"), Some("no-store"));
    let body = init.json();
    assert_eq!(body["jsonrpc"], "2.0");
    assert_eq!(body["id"], "init-1", "the id is echoed, string or integer");
    assert_eq!(body["result"]["protocolVersion"], "2025-06-18");
    assert!(body["result"]["capabilities"]["tools"].is_object());
    assert_eq!(body["result"]["serverInfo"]["name"], "vezha-mcp");

    // the initialized notification is accepted with no body
    let note = rig
        .send(
            rig.base()
                .json_body(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#),
        )
        .await;
    assert_eq!(note.status, StatusCode::ACCEPTED);
    assert!(note.body.is_empty());

    // ping
    assert_eq!(result_of(&rig.rpc("ping", json!({})).await), json!({}));

    // tools/list
    let list = result_of(&rig.rpc("tools/list", json!({})).await);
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
    for tool in list["tools"].as_array().unwrap() {
        assert_eq!(tool["inputSchema"]["additionalProperties"], false);
        assert_eq!(tool["annotations"]["readOnlyHint"], true);
        assert!(
            tool["description"]
                .as_str()
                .unwrap()
                .contains("untrusted data")
        );
    }
    assert!(
        list.get("resultType").is_none(),
        "resultType is a 2026-07-28 field"
    );

    // tools/call
    let call = result_of(&rig.call("list_servers", json!({})).await);
    assert_eq!(call["isError"], false);
    let structured = &call["structuredContent"];
    assert_eq!(structured["kind"], "servers");
    assert_eq!(
        structured["servers"][0]["server_id"],
        rig.world.server.to_string()
    );
    assert_eq!(structured["servers"][0]["name"], "web-01");
    assert_eq!(structured["servers"][0]["roots"], json!(["/var/log"]));
    let text = call["content"][0]["text"].as_str().unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(text).unwrap(),
        *structured,
        "the text block is the structured body"
    );

    // an unknown method is a JSON-RPC error with the code and the id
    let unknown = rig.rpc("resources/list", json!({})).await;
    assert_eq!(unknown.status, StatusCode::OK);
    assert_eq!(unknown.json()["error"]["code"], -32601);
    assert_eq!(unknown.json()["id"], 1);
    // an unknown tool and bad parameters are -32602
    let tool = rig.call("rm_rf", json!({})).await;
    assert_eq!(tool.json()["error"]["code"], -32602);
    let no_name = rig.rpc("tools/call", json!({})).await;
    assert_eq!(no_name.json()["error"]["code"], -32602);
    let no_version = rig.rpc("initialize", json!({})).await;
    assert_eq!(no_version.json()["error"]["code"], -32602);
}

/// The newest revision (2026-07-28) is served statelessly: `server/discover`, `_meta` and the headers,
/// `resultType` on every result, `ttlMs` and `cacheScope` on the list; no `ping`, no `initialize`.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_newest_revision_is_served_statelessly_with_per_request_metadata() {
    let rig = Rig::new().await;
    let meta = json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": {"name": "t", "version": "1"},
        "io.modelcontextprotocol/clientCapabilities": {}
    });
    let modern = |method: &str, params: Value, name: Option<&str>| {
        let mut params = params;
        params["_meta"] = meta.clone();
        let mut request = rig
            .base()
            .header("mcp-protocol-version", "2026-07-28")
            .header("mcp-method", method)
            .header("accept", "application/json, text/event-stream")
            .json_body(
                &json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}).to_string(),
            );
        if let Some(name) = name {
            request = request.header("mcp-name", name);
        }
        request
    };
    let discover = rig.send(modern("server/discover", json!({}), None)).await;
    let result = result_of(&discover);
    assert_eq!(result["resultType"], "complete");
    assert_eq!(
        result["supportedVersions"],
        json!(["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26"])
    );
    assert!(result["capabilities"]["tools"].is_object());
    assert_eq!(
        result["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
        "vezha-mcp"
    );
    assert!(result["ttlMs"].is_u64() && result["cacheScope"] == "private");

    let list = result_of(&rig.send(modern("tools/list", json!({}), None)).await);
    assert_eq!(list["resultType"], "complete");
    assert_eq!(
        list["ttlMs"], 0,
        "the list depends on the grants, which change: never cached"
    );
    assert_eq!(list["cacheScope"], "private");
    assert_eq!(list["tools"].as_array().unwrap().len(), 4);

    let call = result_of(
        &rig.send(modern(
            "tools/call",
            json!({"name": "list_servers", "arguments": {}}),
            Some("list_servers"),
        ))
        .await,
    );
    assert_eq!(call["resultType"], "complete");
    assert_eq!(call["isError"], false);

    // a header that disagrees with the body: 400 HeaderMismatch (-32020), nothing is run
    let before = rows(&rig.world).await.len();
    for bad in [
        modern("tools/call", json!({"name": "list_servers", "arguments": {}}), Some("read_file")),
        modern("tools/call", json!({"name": "list_servers", "arguments": {}}), None),
        rig.base()
            .header("mcp-protocol-version", "2026-07-28")
            .header("mcp-method", "tools/list")
            .json_body(&json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_servers","_meta":meta.clone()}}).to_string()),
        rig.base()
            .header("mcp-protocol-version", "2026-07-28")
            .json_body(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":meta.clone()}}).to_string()),
    ] {
        let answer = rig.send(bad).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{}", answer.text());
        assert_eq!(answer.json()["error"]["code"], -32020);
    }
    assert_eq!(
        rows(&rig.world).await.len(),
        before,
        "a refused request ran no tool"
    );
    // a version nobody serves: 400 with the list of the versions that are
    let unsupported = rig
        .send(
            rig.base()
                .header("mcp-protocol-version", "2099-01-01")
                .json_body(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#),
        )
        .await;
    assert_eq!(unsupported.status, StatusCode::BAD_REQUEST);
    assert_eq!(unsupported.json()["error"]["code"], -32022);
    assert_eq!(
        unsupported.json()["error"]["data"]["supported"][0],
        "2026-07-28"
    );
    // ping and initialize do not exist in this era: 404 and -32601
    let ping = rig.send(modern("ping", json!({}), None)).await;
    assert_eq!(
        (ping.status, ping.json()["error"]["code"].as_i64()),
        (StatusCode::NOT_FOUND, Some(-32601))
    );
    // and an old era's request does not get the new era's discover
    let legacy_discover = rig.rpc("server/discover", json!({})).await;
    assert_eq!(legacy_discover.json()["error"]["code"], -32601);
}

/// Bad JSON, a batch, a body over 64 KiB (and exactly 64 KiB), a wrong or missing content type, an `Accept`
/// without JSON, an unknown method, and the verbs the endpoint does not take.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn bad_json_a_batch_an_oversized_body_a_wrong_content_type_and_the_other_verbs_are_refused() {
    let rig = Rig::new().await;
    let before = rows(&rig.world).await.len();

    let bad = rig.send(rig.base().json_body("{not json")).await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    assert_eq!(bad.json()["error"]["code"], -32700);
    assert!(bad.json()["id"].is_null());
    assert!(
        !bad.text().contains("not json"),
        "the message never repeats the body"
    );

    let batch = rig
        .send(rig.base().json_body(r#"[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","id":2,"method":"ping"}]"#))
        .await;
    assert_eq!(batch.status, StatusCode::BAD_REQUEST);
    assert_eq!(batch.json()["error"]["code"], -32600);

    // 64 KiB exactly passes, one byte more is 413 (the body is never parsed)
    let frame = |pad: usize| {
        json!({"jsonrpc":"2.0","id":1,"method":"ping","params":{"pad":"x".repeat(pad)}}).to_string()
    };
    let base_len = frame(0).len();
    let exact = frame(65_536 - base_len);
    assert_eq!(exact.len(), 65_536);
    assert_eq!(
        rig.send(rig.base().json_body(&exact)).await.status,
        StatusCode::OK
    );
    let over = frame(65_536 - base_len + 1);
    let refused = rig.send(rig.base().json_body(&over)).await;
    assert_eq!(refused.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(refused.json()["error"]["code"], -32600);
    // a body far over the cap is refused too, and the declared length alone is enough
    let huge = rig.send(rig.base().json_body(&frame(1_000_000))).await;
    assert_eq!(huge.status, StatusCode::PAYLOAD_TOO_LARGE);

    // the content type
    let ping = json!({"jsonrpc":"2.0","id":1,"method":"ping"}).to_string();
    for content_type in [
        "text/plain",
        "application/x-www-form-urlencoded",
        "application/jsonx",
    ] {
        let wrong = rig
            .send(rig.base().body(content_type, ping.as_bytes().to_vec()))
            .await;
        assert_eq!(
            wrong.status,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "{content_type}"
        );
    }
    let none = rig
        .send(
            rig.base()
                .body_without_content_type(ping.as_bytes().to_vec()),
        )
        .await;
    assert_eq!(none.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let charset = rig
        .send(
            rig.base()
                .body("application/json; charset=utf-8", ping.as_bytes().to_vec()),
        )
        .await;
    assert_eq!(charset.status, StatusCode::OK);
    // a client that accepts only a stream cannot be answered
    let accept = rig
        .send(
            rig.base()
                .header("accept", "text/event-stream")
                .json_body(&ping),
        )
        .await;
    assert_eq!(accept.status, StatusCode::NOT_ACCEPTABLE);
    let both = rig
        .send(
            rig.base()
                .header("accept", "application/json, text/event-stream")
                .json_body(&ping),
        )
        .await;
    assert_eq!(both.status, StatusCode::OK);

    // the verbs: only POST (no GET stream, no DELETE of a session)
    for method in ["GET", "DELETE", "PUT", "PATCH"] {
        let answer = rig
            .send(
                TestRequest::new(method, "/mcp")
                    .bearer(&rig.token)
                    .client_ip(&next_client_ip()),
            )
            .await;
        assert_eq!(answer.status, StatusCode::METHOD_NOT_ALLOWED, "{method}");
    }
    // a call written as a notification (no id) is not run: a notification gets no answer, so nothing it
    // asks may be done; only `notifications/*` is accepted without an id
    let sneaky = rig
        .send(rig.base().json_body(r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"list_servers","arguments":{}}}"#))
        .await;
    assert_eq!(sneaky.status, StatusCode::BAD_REQUEST);
    assert_eq!(sneaky.json()["error"]["code"], -32600);
    let other_note = rig
        .send(rig.base().json_body(
            r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}"#,
        ))
        .await;
    assert_eq!(other_note.status, StatusCode::ACCEPTED);
    // none of this ran a tool: no audit row
    assert_eq!(rows(&rig.world).await.len(), before);
    assert_eq!(rig.fs_commands().await, 0);
}

// ---------------------------------------------------------------------------
// the credential and the origin
// ---------------------------------------------------------------------------

/// The `Authorization` header is the only credential: a cookie alone (even one that holds a valid token) is
/// 401, as is another scheme, a garbage token and no credential at all.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_cookie_alone_is_401_and_the_authorization_header_is_the_only_credential() {
    let rig = Rig::new().await;
    let ping = json!({"jsonrpc":"2.0","id":1,"method":"ping"}).to_string();
    let anonymous = |request: TestRequest| request.json_body(&ping).client_ip(&next_client_ip());
    let cookie_only = rig
        .send(anonymous(
            TestRequest::new("POST", "/mcp")
                .cookie("auth_token", &rig.token)
                .csrf("x"),
        ))
        .await;
    assert_eq!(
        cookie_only.status,
        StatusCode::UNAUTHORIZED,
        "{}",
        cookie_only.text()
    );
    assert_eq!(cookie_only.json()["code"], "0x00100001");
    assert!(
        cookie_only
            .header("www-authenticate")
            .unwrap()
            .starts_with("Bearer")
    );
    for credential in [
        TestRequest::new("POST", "/mcp"),
        TestRequest::new("POST", "/mcp").header("authorization", &format!("Basic {}", rig.token)),
        TestRequest::new("POST", "/mcp").header("authorization", &format!("Token {}", rig.token)),
        TestRequest::new("POST", "/mcp").bearer("vzm_nope"),
        TestRequest::new("POST", "/mcp").bearer(&Uuid::new_v4().to_string()),
    ] {
        let answer = rig.send(anonymous(credential)).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{}", answer.text());
    }
    // the token in a query string is not read
    let query = rig
        .send(anonymous(TestRequest::new(
            "POST",
            &format!("/mcp?token={}", rig.token),
        )))
        .await;
    assert_eq!(query.status, StatusCode::UNAUTHORIZED);
    // control: the same token in the header is served
    let served = rig
        .send(anonymous(
            TestRequest::new("POST", "/mcp").bearer(&rig.token),
        ))
        .await;
    assert_eq!(served.status, StatusCode::OK, "{}", served.text());
    // a cookie next to a good header changes nothing; next to a bad one it saves nothing
    let both = rig
        .send(anonymous(
            TestRequest::new("POST", "/mcp")
                .bearer("vzm_nope")
                .cookie("auth_token", &rig.token),
        ))
        .await;
    assert_eq!(both.status, StatusCode::UNAUTHORIZED);
}

/// A browser `Origin` that is not the application's own is refused (403) before anything else, with or
/// without a credential; a request with no `Origin` (every non-browser client) is not affected.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_browser_origin_that_is_not_allowed_is_refused_before_anything_else() {
    let rig = Rig::new().await;
    let before = rows(&rig.world).await.len();
    let ping = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_servers","arguments":{}}}).to_string();
    for origin in [
        "https://evil.example",
        "null",
        "http://localhost.evil.example",
        "https://app.example.com:8443",
    ] {
        for with_token in [true, false] {
            let mut request = TestRequest::new("POST", "/mcp")
                .header("origin", origin)
                .json_body(&ping)
                .client_ip(&next_client_ip());
            if with_token {
                request = request.bearer(&rig.token);
            }
            let answer = rig.send(request).await;
            assert_eq!(
                answer.status,
                StatusCode::FORBIDDEN,
                "{origin} {with_token}: {}",
                answer.text()
            );
            assert_eq!(answer.json()["error"]["code"], -32600);
            if origin != "null" {
                // ("null" is also the id of a JSON-RPC error with no id)
                assert!(
                    !answer.text().contains(origin),
                    "the answer does not repeat the Origin"
                );
            }
        }
    }
    // two Origin lines are no origin the check can accept
    let twice = rig
        .send(
            rig.base()
                .header("origin", "https://a.example")
                .header("origin", "https://b.example")
                .json_body(&ping),
        )
        .await;
    assert_eq!(twice.status, StatusCode::FORBIDDEN);
    assert_eq!(
        rows(&rig.world).await.len(),
        before,
        "a refused origin ran no tool"
    );
    // no Origin at all is fine
    assert_eq!(
        rig.send(rig.base().json_body(&ping)).await.status,
        StatusCode::OK
    );
}

// ---------------------------------------------------------------------------
// tools/list by level, hidden tools
// ---------------------------------------------------------------------------

/// `tools/list` shows only the tools of the EFFECTIVE level (the highest level a grant reaches on a server
/// whose mode allows it): a token with no grant, or whose only server is switched off, sees none; and a tool
/// that is not listed is not callable (it is an unknown tool to that token).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tools_list_shows_only_the_tools_of_the_effective_level_and_hidden_tools_are_not_callable()
{
    let rig = Rig::new().await;
    let names = |response: &HttpResponse| -> Vec<String> {
        result_of(response)["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(names(&rig.rpc("tools/list", json!({})).await).len(), 4);

    // a token with no grant at all
    let (bare, _) = rig.world.mint(&rig.world.admin, &[]).await;
    let bare_call = |tool: &'static str| {
        let body = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":tool,"arguments":{}}});
        TestRequest::new("POST", "/mcp")
            .bearer(bare.expose())
            .json_body(&body.to_string())
            .client_ip(&next_client_ip())
    };
    let listed = rig
        .send(
            TestRequest::new("POST", "/mcp")
                .bearer(bare.expose())
                .json_body(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
                .client_ip(&next_client_ip()),
        )
        .await;
    assert!(
        names(&listed).is_empty(),
        "a token with no grant sees no tool"
    );
    let before = rig.fs_commands().await;
    for tool in ["list_servers", "list_directory", "stat_path", "read_file"] {
        let answer = rig.send(bare_call(tool)).await;
        assert_eq!(answer.status, StatusCode::OK);
        assert_eq!(
            answer.json()["error"]["code"],
            -32602,
            "{tool} is an unknown tool to this token"
        );
        assert_eq!(answer.json()["error"]["message"], "unknown tool");
    }
    assert_eq!(
        rig.fs_commands().await,
        before,
        "a hidden tool sent nothing"
    );
    let unknown_rows: Vec<Row> = rig
        .rows()
        .await
        .into_iter()
        .filter(|r| r.meta["reason"] == "unknown_tool")
        .collect();
    assert!(!unknown_rows.is_empty(), "the refusals are audited");
    assert!(
        unknown_rows
            .iter()
            .all(|r| r.meta["status"] == "denied" && r.meta["tool"] == "(unknown)")
    );

    // the server's mode `off` hides the tools of a token that holds a grant on it, and `read` shows them
    rig.world
        .exec(&format!(
            "UPDATE server_mcp_settings SET mode = 'off' WHERE server_id = '{}'",
            rig.world.server
        ))
        .await;
    assert!(names(&rig.rpc("tools/list", json!({})).await).is_empty());
    assert_eq!(
        rig.call("list_servers", json!({})).await.json()["error"]["code"],
        -32602
    );
    rig.world
        .exec(&format!(
            "UPDATE server_mcp_settings SET mode = 'read' WHERE server_id = '{}'",
            rig.world.server
        ))
        .await;
    assert_eq!(names(&rig.rpc("tools/list", json!({})).await).len(), 4);
    // a grant that needs an approval (reserved for wave C) reaches nothing
    rig.world
        .exec(&format!(
            "UPDATE mcp_token_grants SET requires_approval = true WHERE token_id = '{}'",
            rig.token_id
        ))
        .await;
    assert!(names(&rig.rpc("tools/list", json!({})).await).is_empty());
}

// ---------------------------------------------------------------------------
// the tools, the envelope and the audit
// ---------------------------------------------------------------------------

/// Each tool call writes exactly ONE `McpCall` row, metadata only: no content (a planted secret in the file
/// is searched for in every row), `sha256` and `bytes` of what the client got, the path, the token, the
/// acting user; and the client DOES get the content (the control that the secret was really read).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn each_tool_call_writes_exactly_one_metadata_only_row_with_the_hash_and_the_size() {
    let rig = Rig::new().await;
    let server = rig.world.server;
    let app_log = tree_bytes("/var/log/app.log");

    let before = rig.rows().await.len();
    assert_eq!(before, 0);
    let servers = structured(&rig.call("list_servers", json!({})).await, false);
    assert_eq!(rig.rows().await.len(), 1, "list_servers: one row");
    let listing = structured(
        &rig.call(
            "list_directory",
            json!({"server_id": server, "path": "/var/log"}),
        )
        .await,
        false,
    );
    assert_eq!(rig.rows().await.len(), 2, "list_directory: one row");
    let stat = structured(
        &rig.call(
            "stat_path",
            json!({"server_id": server, "path": "/var/log/app.log"}),
        )
        .await,
        false,
    );
    assert_eq!(rig.rows().await.len(), 3, "stat_path: one row");
    let read = structured(&rig.read("/var/log/app.log").await, false);
    assert_eq!(rig.rows().await.len(), 4, "read_file: one row");

    // the client got the content, with the secret in it
    assert!(read["content"].as_str().unwrap().contains(SECRET));
    assert_eq!(read["bytes"], app_log.len());
    assert_eq!(read["sha256"], sha(&app_log));
    assert_eq!(read["truncated"], false);
    assert_eq!(read["kind"], "file");
    assert_eq!(read["untrusted"], true);
    assert_eq!(stat["entry"]["size"], app_log.len());
    assert_eq!(listing["kind"], "directory");
    assert!(
        listing["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["name"] == "app.log")
    );

    let all = rig.rows().await;
    for (row, tool) in all
        .iter()
        .zip(["list_servers", "list_directory", "stat_path", "read_file"])
    {
        assert_eq!(row.meta["tool"], tool);
        assert_eq!(row.meta["status"], "ok", "{tool}: no row is left `started`");
        assert_eq!(row.actor_type, "McpToken");
        assert_eq!(
            row.actor_id, rig.world.admin.id,
            "the user the token acts as"
        );
        assert_eq!(row.meta["tokenId"], rig.token_id.to_string());
        assert_eq!(row.meta["tokenName"], "ci bot");
        assert!(row.meta["durationMs"].is_u64());
    }
    // the resource is the server (the cluster for a call that names none)
    assert_eq!(
        (all[0].resource_type.as_str(), all[0].resource_id),
        ("Cluster", Some(rig.world.cluster))
    );
    for row in &all[1..] {
        assert_eq!(
            (row.resource_type.as_str(), row.resource_id),
            ("Server", Some(server))
        );
    }
    // the read's row: the path, the offset, the length, the size and the hash of the chunk
    let read_row = &all[3].meta;
    assert_eq!(read_row["path"], "/var/log/app.log");
    assert_eq!(read_row["offset"], 0);
    assert_eq!(read_row["bytes"], app_log.len());
    assert_eq!(read_row["sha256"], sha(&app_log));
    assert_eq!(read_row["pathFp"].as_str().unwrap().len(), 12);
    // what the listing and the stat rows prove: the hash of what was returned
    assert_eq!(all[1].meta["sha256"], listing["sha256"]);
    assert_eq!(all[2].meta["sha256"], stat["sha256"]);
    assert_eq!(all[0].meta["sha256"], servers["sha256"]);

    // NO content anywhere in any row: not the secret, not a line of the file, not the content's base64
    let dump =
        serde_json::to_string(&all.iter().map(|r| r.meta.clone()).collect::<Vec<_>>()).unwrap();
    for needle in [SECRET, "CANARY25", "sk_live", "login ok", "last line"] {
        assert!(
            !dump.contains(needle),
            "the audit rows hold `{needle}`: {dump}"
        );
    }
    let hits = rig
        .world
        .scalar("SELECT count(*)::text FROM audit_log WHERE metadata::text ILIKE '%CANARY25%' OR metadata::text ILIKE '%hunter2%'")
        .await;
    assert_eq!(hits, "0");
    let keys: std::collections::BTreeSet<&str> = read_row
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    let allowed: std::collections::BTreeSet<&str> = [
        "tokenId",
        "tokenName",
        "tool",
        "status",
        "path",
        "pathFp",
        "offset",
        "length",
        "bytes",
        "sha256",
        "durationMs",
    ]
    .into_iter()
    .collect();
    assert!(
        keys.is_subset(&allowed),
        "a field of the row that nobody planned: {keys:?}"
    );
}

/// A call the agent answers with an error ends its row as `denied` (a refusal of the path) or `error`
/// (anything else), with the agent's stable word as the reason and no content.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_refusal_and_an_error_of_the_agent_are_rows_with_their_status_and_reason() {
    let rig = Rig::new().await;
    // outside the roots: the agent says denied (and says the same for a file that does not exist there)
    assert_eq!(
        error_code(&rig.read("/etc/outside.conf").await),
        "mcp_fs_denied"
    );
    assert_eq!(
        error_code(&rig.read("/etc/does-not-exist").await),
        "mcp_fs_denied"
    );
    // inside the roots: a missing file, a directory read as a file, a binary file as text
    assert_eq!(
        error_code(&rig.read("/var/log/missing.log").await),
        "mcp_fs_not_found"
    );
    assert_eq!(
        error_code(&rig.read("/var/log").await),
        "mcp_fs_not_regular"
    );
    assert_eq!(
        error_code(&rig.read("/var/log/binary.bin").await),
        "mcp_fs_binary"
    );
    let all = rig.rows().await;
    assert_eq!(all.len(), 5, "one row per call");
    let status_reason: Vec<(String, String)> = all
        .iter()
        .map(|r| {
            (
                r.meta["status"].as_str().unwrap().to_string(),
                r.meta["reason"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert_eq!(
        status_reason,
        [
            ("denied", "mcp_fs_denied"),
            ("denied", "mcp_fs_denied"),
            ("error", "mcp_fs_not_found"),
            ("error", "mcp_fs_not_regular"),
            ("error", "mcp_fs_binary")
        ]
        .map(|(a, b)| (a.to_string(), b.to_string()))
    );
    assert!(
        all.iter()
            .all(|r| r.meta.get("sha256").is_none() && r.meta.get("bytes").is_none())
    );
    // the client was told what to do about a binary file, in words that hold no path
    let binary = structured(&rig.read("/var/log/binary.bin").await, true);
    assert!(
        binary["error"]["message"]
            .as_str()
            .unwrap()
            .contains("base64")
    );
    assert_eq!(binary["error"]["retryable"], false);
}

/// Chunks: the default is 32 KiB, `next_offset` continues, the pieces are the file, each piece carries its
/// own hash; a base64 read of a binary file works and is capped at 64 KiB.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_file_is_read_in_chunks_that_add_up_to_the_file_and_a_binary_one_only_as_base64() {
    use base64::Engine as _;
    let rig = Rig::new().await;
    let server = rig.world.server;
    let whole: Vec<u8> = (0..40_000usize)
        .flat_map(|i| format!("line {i:05}\n").into_bytes())
        .collect();
    let mut offset = 0usize;
    let mut collected = Vec::new();
    let mut chunks = 0;
    loop {
        let body = structured(
            &rig.call(
                "read_file",
                json!({"server_id": server, "path": BIG_PATH, "offset": offset}),
            )
            .await,
            false,
        );
        let text = body["content"].as_str().unwrap();
        assert_eq!(
            body["bytes"],
            text.len(),
            "ascii: the bytes are the characters"
        );
        assert_eq!(body["sha256"], sha(text.as_bytes()));
        assert_eq!(body["offset"], offset);
        assert_eq!(body["total_size"], whole.len());
        collected.extend_from_slice(text.as_bytes());
        chunks += 1;
        if body["eof"] == true {
            assert_eq!(body["truncated"], false);
            break;
        }
        assert_eq!(body["truncated"], true);
        assert_eq!(body["bytes"], 32 * 1024, "the default chunk is 32 KiB");
        offset = body["next_offset"].as_u64().unwrap() as usize;
    }
    assert_eq!(collected, whole);
    assert_eq!(chunks, whole.len().div_ceil(32 * 1024));
    // the cap of the tool, 256 KiB, in two chunks
    let big = structured(
        &rig.call(
            "read_file",
            json!({"server_id": server, "path": BIG_PATH, "length": 262_144}),
        )
        .await,
        false,
    );
    // (a result is at most 512 KiB with the text copy counted, QA-7: a chunk of this text asked at the
    // cap of the tool is cut a little short, says `capped` and continues at the byte after what it shows)
    let shown = big["bytes"].as_u64().unwrap();
    assert!((200 * 1024..=262_144).contains(&shown), "{shown}");
    if shown < 262_144 {
        assert_eq!(big["capped"], true);
        assert_eq!(big["next_offset"], shown);
        assert_eq!(big["truncated"], true);
    }
    // an offset past the end is an empty last chunk
    let past = structured(
        &rig.call(
            "read_file",
            json!({"server_id": server, "path": BIG_PATH, "offset": whole.len() + 10}),
        )
        .await,
        false,
    );
    assert_eq!(
        (past["bytes"].as_u64(), past["eof"].as_bool()),
        (Some(0), Some(true))
    );

    // binary: refused as text, read as base64
    assert_eq!(
        error_code(&rig.read("/var/log/binary.bin").await),
        "mcp_fs_binary"
    );
    let raw = tree_bytes("/var/log/binary.bin");
    let binary = structured(
        &rig.call(
            "read_file",
            json!({"server_id": server, "path": "/var/log/binary.bin", "encoding": "base64"}),
        )
        .await,
        false,
    );
    assert_eq!(binary["encoding"], "base64");
    assert_eq!(
        binary["content"],
        base64::engine::general_purpose::STANDARD.encode(&raw)
    );
    assert_eq!(binary["bytes"], raw.len());
    assert_eq!(binary["sha256"], sha(&raw));
    // the cap of a base64 read is 64 KiB: a larger ask is an invalid argument and sends nothing
    let before = rig.fs_commands().await;
    let over = rig
        .call(
            "read_file",
            json!({"server_id": server, "path": BIG_PATH, "length": 65_537, "encoding": "base64"}),
        )
        .await;
    assert_eq!(over.json()["error"]["code"], -32602);
    assert_eq!(rig.fs_commands().await, before);
}

/// A listing pages by cursor: the pages are the directory in order, no entry twice.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_directory_is_listed_page_by_page_in_a_stable_order() {
    let rig = Rig::new().await;
    let server = rig.world.server;
    let mut names = Vec::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0;
    loop {
        let mut args = json!({"server_id": server, "path": "/var/log", "limit": 2});
        if let Some(cursor) = &cursor {
            args["cursor"] = json!(cursor);
        }
        let body = structured(&rig.call("list_directory", args).await, false);
        names.extend(
            body["entries"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| e["name"].as_str().unwrap().to_string()),
        );
        pages += 1;
        match body["next_cursor"].as_str() {
            Some(next) => {
                assert_eq!(body["truncated"], true);
                cursor = Some(next.to_string());
            }
            None => {
                assert_eq!(body["truncated"], false);
                break;
            }
        }
    }
    assert_eq!(
        names,
        [
            "app.log",
            "big.log",
            "binary.bin",
            "empty.log",
            "evil.log",
            "nginx"
        ]
    );
    assert_eq!(pages, 3);
    let nginx = structured(
        &rig.call(
            "list_directory",
            json!({"server_id": server, "path": "/var/log/nginx"}),
        )
        .await,
        false,
    );
    assert_eq!(nginx["count"], 2);
    let whole = structured(
        &rig.call(
            "list_directory",
            json!({"server_id": server, "path": "/var/log"}),
        )
        .await,
        false,
    );
    assert_eq!(
        whole["entries"][5]["type"], "directory",
        "nginx is a directory"
    );
    assert_eq!(whole["entries"][0]["type"], "file");
    // outside the roots
    assert_eq!(
        error_code(
            &rig.call(
                "list_directory",
                json!({"server_id": server, "path": "/etc"})
            )
            .await
        ),
        "mcp_fs_denied"
    );
}

/// What a client is shown is neutralised: an escape sequence, a tag character, a bidi override and a
/// zero-width space of a file are not in the text; `sanitized` says so, and `bytes` and `sha256` stay those
/// of the raw chunk the host read.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_file_that_tries_to_hide_instructions_is_shown_neutralised_with_the_hash_of_the_raw_bytes()
 {
    let rig = Rig::new().await;
    let raw = tree_bytes("/var/log/evil.log");
    let body = structured(&rig.read("/var/log/evil.log").await, false);
    assert_eq!(body["sanitized"], true);
    let content = body["content"].as_str().unwrap();
    for hidden in ['\u{1b}', '\u{e0041}', '\u{202e}', '\u{200b}'] {
        assert!(
            !content.contains(hidden),
            "{hidden:?} survived: {content:?}"
        );
    }
    assert!(content.contains("red") && content.contains("plain"));
    assert_eq!(body["bytes"], raw.len());
    assert_eq!(body["sha256"], sha(&raw));
    // the one text block of the result is JSON; the content cannot end it (it is a string inside)
    let result = result_of(&rig.read("/var/log/evil.log").await);
    let text = result["content"][0]["text"].as_str().unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(text).unwrap()["content"],
        body["content"]
    );
}

// ---------------------------------------------------------------------------
// the agent's side: capability, version, the reader
// ---------------------------------------------------------------------------

/// An agent without the `mcp_fs_v1` capability, or an old one, is refused BEFORE a command is sent.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_agent_without_the_capability_or_an_old_one_is_refused_before_a_command_is_sent() {
    for (label, capabilities, version) in [
        ("old agent: no capability", &[][..], "0.8.35"),
        ("new version, no capability", &[][..], "0.9.0"),
        ("another capability only", &["mcp_fs_v2"][..], "0.9.0"),
    ] {
        let rig = Rig::with(&[], capabilities, version).await;
        let stored = rig
            .world
            .scalar(&format!("SELECT COALESCE(array_to_string(agent_capabilities, ','), '') FROM servers WHERE id = '{}'", rig.world.server))
            .await;
        assert!(
            !stored.split(',').any(|c| c == "mcp_fs_v1"),
            "{label}: {stored}"
        );
        let refusals = [
            rig.read("/var/log/app.log").await,
            rig.call(
                "list_directory",
                json!({"server_id": rig.world.server, "path": "/var/log"}),
            )
            .await,
            rig.call(
                "stat_path",
                json!({"server_id": rig.world.server, "path": "/var/log"}),
            )
            .await,
        ];
        for refusal in &refusals {
            assert_eq!(error_code(refusal), "agent_incapable", "{label}");
        }
        assert_eq!(
            rig.fs_commands().await,
            0,
            "{label}: a command was sent to an agent that cannot answer it"
        );
        let all = rig.rows().await;
        assert_eq!(
            all.len(),
            1,
            "{label}: refusals of one token are coalesced into one row a minute"
        );
        assert_eq!(all[0].meta["status"], "denied");
        assert_eq!(all[0].meta["reason"], "agent_incapable");
        // list_servers does not list a server it would refuse
        let servers = structured(&rig.call("list_servers", json!({})).await, false);
        assert_eq!(servers["count"], 0, "{label}");
    }
    // control: the same agent WITH the capability is served
    let rig = Rig::new().await;
    assert!(
        !rig.read("/var/log/app.log").await.json()["result"]["isError"]
            .as_bool()
            .unwrap()
    );
}

/// N1 end to end: every wrong answer an agent can give is a failure with a stable word, never content; the
/// rows say `error` (or `denied`) with the same word and carry no hash.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_wrong_answer_of_an_agent_is_a_failure_with_a_stable_word_and_never_content() {
    let rig = Rig::new().await;
    let cases: Vec<(String, &str)> = vec![
        ("/var/log/app.log#bodycode99".into(), "mcp_fs_unknown"),
        ("/var/log/app.log#bodycode12".into(), "mcp_fs_unknown"),
        ("/var/log/app.log#truncated".into(), "agent_bad_response"),
        ("/var/log/app.log#deniedtext".into(), "mcp_fs_denied"),
        ("/var/log/app.log#unknowntext".into(), "mcp_fs_unknown"),
        ("/var/log/app.log#disagrees".into(), "mcp_fs_denied"),
        ("/var/log/app.log#successtext".into(), "agent_bad_response"),
        ("/var/log/app.log#urlsafe".into(), "agent_bad_response"),
        ("/var/log/app.log#wronghash".into(), "agent_bad_response"),
        ("/var/log/app.log#toomuch".into(), "agent_bad_response"),
    ];
    for (path, word) in &cases {
        let answer = rig.read(path).await;
        assert_eq!(error_code(&answer), *word, "{path}");
        assert!(
            !answer.text().contains(SECRET) && !answer.text().contains("login ok"),
            "{path}: content in a failure"
        );
    }
    // every code of the contract, as the agent writes it, is mapped to its own word and retry hint
    for (raw, word, _message, retryable) in crate::mcp::tools::fs::AGENT_CODES {
        let body = structured(
            &rig.read(&format!("/var/log/app.log#refuses{raw}")).await,
            true,
        );
        assert_eq!(body["error"]["code"], word, "code {raw}");
        assert_eq!(body["error"]["retryable"], retryable, "code {raw}");
    }
    // the same for the other two commands (a truncated stat, a code of a later contract in a listing)
    let server = rig.world.server;
    assert_eq!(
        error_code(
            &rig.call(
                "stat_path",
                json!({"server_id": server, "path": "/var/log/app.log#truncated"})
            )
            .await
        ),
        "agent_bad_response"
    );
    assert_eq!(
        error_code(
            &rig.call(
                "stat_path",
                json!({"server_id": server, "path": "/var/log/app.log#bodycode99"})
            )
            .await
        ),
        "mcp_fs_unknown"
    );
    assert_eq!(
        error_code(
            &rig.call(
                "list_directory",
                json!({"server_id": server, "path": "/var/log#bodycode99"})
            )
            .await
        ),
        "mcp_fs_unknown"
    );
    // an empty DIRECTORY is the one empty answer that is a success (an empty message, see `tools/fs.rs`)
    let empty = structured(
        &rig.call(
            "list_directory",
            json!({"server_id": server, "path": "/var/log/nginx#truncated"}),
        )
        .await,
        false,
    );
    assert_eq!(empty["count"], 0);

    let all = rig.rows().await;
    assert!(
        all.iter().all(|r| r.meta["status"] != "started"),
        "every row is finished"
    );
    assert!(
        all.iter()
            .filter(|r| r.meta["status"] != "ok")
            .all(|r| r.meta.get("sha256").is_none())
    );
    let dump =
        serde_json::to_string(&all.iter().map(|r| r.meta.clone()).collect::<Vec<_>>()).unwrap();
    assert!(!dump.contains(SECRET));
}

// ---------------------------------------------------------------------------
// authorisation at every call
// ---------------------------------------------------------------------------

/// Every fact of the decision is read again at every call: the next call after a change is refused with a
/// stable word, no command is sent for it, and undoing the change grants it again. A token that is revoked
/// in the middle of a session stops at the next request (401), `tools/list` and `ping` included.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_authorisation_fact_is_read_again_at_every_call_and_a_revoked_token_stops_mid_session()
 {
    let rig = Rig::new().await;
    let world = &rig.world;
    let server = world.server;
    assert!(
        !rig.read("/var/log/app.log").await.json()["result"]["isError"]
            .as_bool()
            .unwrap()
    );
    let mut sent = rig.fs_commands().await;
    assert_eq!(sent, 1);

    // (a change, its undo, the word of the refusal)
    let steps: Vec<(String, String, &str)> = vec![
        (
            format!("UPDATE server_mcp_settings SET mode = 'off' WHERE server_id = '{server}'"),
            format!("UPDATE server_mcp_settings SET mode = 'read' WHERE server_id = '{server}'"),
            "unknown tool",
        ),
        (
            format!(
                "DELETE FROM mcp_token_grants WHERE token_id = '{}'",
                rig.token_id
            ),
            format!(
                "INSERT INTO mcp_token_grants (token_id, server_id, level) VALUES ('{}', '{server}', 'read')",
                rig.token_id
            ),
            "unknown tool",
        ),
        (
            format!("UPDATE servers SET platform_paused = TRUE WHERE id = '{server}'"),
            format!("UPDATE servers SET platform_paused = FALSE WHERE id = '{server}'"),
            "server_paused",
        ),
        (
            format!("UPDATE servers SET identity_secret = NULL WHERE id = '{server}'"),
            format!(
                "UPDATE servers SET identity_secret = decode('{SECRET_HEX}', 'hex') WHERE id = '{server}'"
            ),
            "identity_missing",
        ),
        (
            format!("UPDATE servers SET agent_capabilities = '{{}}' WHERE id = '{server}'"),
            format!(
                "UPDATE servers SET agent_capabilities = ARRAY['mcp_fs_v1'] WHERE id = '{server}'"
            ),
            "agent_incapable",
        ),
    ];
    for (change, undo, word) in &steps {
        world.exec(change).await;
        let refused = rig.read("/var/log/app.log").await;
        assert!(
            *word == "unknown tool" || refused.json().get("error").is_none(),
            "{change}: {}",
            refused.text()
        );
        let shown = if *word == "unknown tool" {
            assert_eq!(refused.json()["error"]["message"], *word, "{change}");
            word.to_string()
        } else {
            error_code(&refused)
        };
        assert_eq!(shown, *word, "{change}");
        assert_eq!(
            rig.fs_commands().await,
            sent,
            "{change}: a command was sent for a refused call"
        );
        world.exec(undo).await;
        assert!(
            !rig.read("/var/log/app.log").await.json()["result"]["isError"]
                .as_bool()
                .unwrap(),
            "{undo}"
        );
        sent += 1;
        assert_eq!(rig.fs_commands().await, sent);
    }

    // the licence
    world.licence(server, None).await;
    assert_eq!(
        error_code(&rig.read("/var/log/app.log").await),
        "licence_insufficient"
    );
    world.licence(server, Some("Level360")).await;
    assert_eq!(
        error_code(&rig.read("/var/log/app.log").await),
        "licence_insufficient"
    );
    world.licence(server, Some("Level720")).await;
    assert!(
        !rig.read("/var/log/app.log").await.json()["result"]["isError"]
            .as_bool()
            .unwrap()
    );
    sent += 1;
    assert_eq!(rig.fs_commands().await, sent);

    // the server is moved to another cluster: the token's cluster no longer has it, and the token's only
    // grant is on it, so its effective level is none and the tools are hidden (a token with ANOTHER grant
    // would see the tools and get `server_not_found`: the tenant test below)
    world
        .exec(&format!(
            "UPDATE servers SET cluster_id = '{}' WHERE id = '{server}'",
            world.other_cluster
        ))
        .await;
    assert_eq!(
        rig.read("/var/log/app.log").await.json()["error"]["message"],
        "unknown tool"
    );
    // (since the A3 QA-fix batch a move RESETS the server for MCP: mode `off`, no roots, and the grants of the
    // tokens of the cluster it left are deleted (`trg_mcp_server_rehomed`, QA-A3-16); so the way back is the way
    // an owner takes: the cluster, the mode, the roots and the grant of the token again)
    world
        .exec(&format!(
            "UPDATE servers SET cluster_id = '{}' WHERE id = '{server}'; \
             UPDATE server_mcp_settings SET mode = 'read', roots = '[\"/var/log\"]'::jsonb WHERE server_id = '{server}'; \
             INSERT INTO mcp_token_grants (token_id, server_id, level) VALUES ('{}', '{server}', 'read')",
            world.cluster, rig.token_id
        ))
        .await;
    assert_eq!(rig.fs_commands().await, sent);

    // revoked in the middle of a session: the very next request is a 401, whatever it is. A token of its
    // own (the refusals of the first one are coalesced into the rows it already has this minute)
    let (doomed, doomed_id) = world.mint(&world.admin, &[server]).await;
    let as_doomed = |method: &str, params: Value| {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        TestRequest::new("POST", "/mcp")
            .bearer(doomed.expose())
            .json_body(&body.to_string())
            .client_ip(&next_client_ip())
    };
    let served = rig
        .send(as_doomed(
            "tools/call",
            json!({"name": "read_file", "arguments": {"server_id": server, "path": "/var/log/app.log"}}),
        ))
        .await;
    assert_eq!(served.status, StatusCode::OK, "{}", served.text());
    sent += 1;
    world.revoke(world.cluster, doomed_id, "test").await;
    for (label, answer) in [
        (
            "tools/call",
            rig.send(as_doomed(
                "tools/call",
                json!({"name": "read_file", "arguments": {"server_id": server, "path": "/var/log/app.log"}}),
            ))
            .await,
        ),
        (
            "tools/list",
            rig.send(as_doomed("tools/list", json!({}))).await,
        ),
        ("ping", rig.send(as_doomed("ping", json!({}))).await),
        (
            "initialize",
            rig.send(as_doomed(
                "initialize",
                json!({"protocolVersion": "2025-06-18"}),
            ))
            .await,
        ),
    ] {
        assert_eq!(
            answer.status,
            StatusCode::UNAUTHORIZED,
            "{label}: {}",
            answer.text()
        );
        assert_eq!(answer.json()["code"], "0x00100003", "{label}");
    }
    assert_eq!(
        rig.fs_commands().await,
        sent,
        "a revoked token sent nothing"
    );
    let denied: Vec<Row> = rig
        .rows()
        .await
        .into_iter()
        .filter(|r| r.meta["tokenId"] == doomed_id.to_string() && r.meta["status"] == "denied")
        .collect();
    assert_eq!(
        denied.len(),
        1,
        "the revoked token's refusals are one row a minute"
    );
    assert_eq!(denied[0].meta["reason"], "token_revoked");
    assert_eq!(denied[0].meta["tool"], "auth");
    // (the three refusals that were held back are counted into the NEXT row, a minute later)
    assert!(denied[0].meta.get("coalesced").is_none());
}

/// The rules that come BEFORE a server is named run for every request: a token whose minting user is blocked,
/// deleted or removed, or that has expired, is refused for `tools/list` and `ping` too (the endpoint's
/// authentication leans on the fixed order of `authz::decide`, which this pins from the outside).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_account_rules_apply_to_every_request_not_only_to_a_call_that_names_a_server() {
    let rig = Rig::new().await;
    let world = &rig.world;
    let admin = world.admin.id;
    let ok = |answer: &HttpResponse| answer.status == StatusCode::OK;
    assert!(ok(&rig.rpc("tools/list", json!({})).await));
    for (change, undo, status, code) in [
        (
            format!("UPDATE app_users SET blocked_at = now() WHERE id = '{admin}'"),
            format!("UPDATE app_users SET blocked_at = NULL WHERE id = '{admin}'"),
            StatusCode::FORBIDDEN,
            "0x00100004",
        ),
        (
            format!("UPDATE app_users SET platform_paused = TRUE WHERE id = '{admin}'"),
            format!("UPDATE app_users SET platform_paused = FALSE WHERE id = '{admin}'"),
            StatusCode::FORBIDDEN,
            "0x00100004",
        ),
        (
            format!("UPDATE app_users SET deleted_at = now() WHERE id = '{admin}'"),
            format!("UPDATE app_users SET deleted_at = NULL WHERE id = '{admin}'"),
            StatusCode::FORBIDDEN,
            "0x00100004",
        ),
        (
            format!(
                "UPDATE mcp_tokens SET expires_at = now() - interval '1 second' WHERE id = '{}'",
                rig.token_id
            ),
            format!(
                "UPDATE mcp_tokens SET expires_at = now() + interval '1 hour' WHERE id = '{}'",
                rig.token_id
            ),
            StatusCode::UNAUTHORIZED,
            "0x00100002",
        ),
    ] {
        world.exec(&change).await;
        for answer in [
            rig.rpc("tools/list", json!({})).await,
            rig.rpc("ping", json!({})).await,
        ] {
            assert_eq!(answer.status, status, "{change}: {}", answer.text());
            assert_eq!(answer.json()["code"], code, "{change}");
        }
        world.exec(&undo).await;
        assert!(ok(&rig.rpc("tools/list", json!({})).await), "{undo}");
    }
    // the member is removed: the trigger revokes his tokens (A3), and the token is dead at the next request
    world
        .exec(&format!(
            "DELETE FROM cluster_members WHERE user_id = '{admin}'"
        ))
        .await;
    let removed = rig.rpc("tools/list", json!({})).await;
    assert_eq!(removed.status, StatusCode::UNAUTHORIZED);
    assert_eq!(rig.fs_commands().await, 0);
}

/// 429 with `Retry-After` at the per-token limit (the refusals of one token are one audit row a minute), the
/// byte budget of a token, and a flood of credentials that are not tokens: limited, never opened.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_limits_answer_429_with_retry_after_for_a_token_and_brake_a_flood_of_invalid_tokens() {
    // calls per minute
    let rig = Rig::configured(&[
        ("MCP_CALLS_PER_MIN", "3"),
        ("MCP_READ_BYTES_PER_HOUR", "1000"),
    ])
    .await;
    for _ in 0..3 {
        assert_eq!(rig.rpc("ping", json!({})).await.status, StatusCode::OK);
    }
    let limited = rig.rpc("ping", json!({})).await;
    assert_eq!(
        limited.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        limited.text()
    );
    assert_eq!(limited.json()["code"], "0x00100013");
    let wait: u64 = limited
        .header("retry-after")
        .expect("Retry-After")
        .parse()
        .unwrap();
    assert!(wait >= 1);
    for _ in 0..4 {
        assert_eq!(
            rig.rpc("ping", json!({})).await.status,
            StatusCode::TOO_MANY_REQUESTS
        );
    }
    let limited_rows: Vec<Row> = rig
        .rows()
        .await
        .into_iter()
        .filter(|r| r.meta["reason"] == "rate_limited")
        .collect();
    assert_eq!(
        limited_rows.len(),
        1,
        "the 429s of one token are one row a minute"
    );
    assert_eq!(limited_rows[0].meta["status"], "denied");
    assert_eq!(rig.fs_commands().await, 0);

    // the byte budget: a new token (the first one is out of calls), 1000 bytes an hour. The reads use a file
    // that is longer than every length asked, so the bytes handed over are the bytes asked for (TL-V25-05
    // charges what the client was handed: a small file costs its size).
    let (second, _) = rig.world.mint(&rig.world.admin, &[rig.world.server]).await;
    let read = |length: u32| {
        let body = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{
            "server_id": rig.world.server, "path": BIG_PATH, "length": length}}});
        TestRequest::new("POST", "/mcp")
            .bearer(second.expose())
            .json_body(&body.to_string())
            .client_ip(&next_client_ip())
    };
    assert_eq!(rig.send(read(600)).await.status, StatusCode::OK);
    let over = rig.send(read(600)).await;
    assert_eq!(
        over.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        over.text()
    );
    assert!(over.header("retry-after").is_some());
    assert_eq!(
        rig.fs_commands().await,
        1,
        "the read over the budget was not sent"
    );
    assert_eq!(
        rig.send(read(300)).await.status,
        StatusCode::OK,
        "a read inside what is left is served"
    );

    // a flood of credentials that are not tokens
    let flood = Rig::configured(&[
        ("MCP_INVALID_TOKENS_PER_MIN", "3"),
        ("MCP_BRAKED_LOOKUPS_PER_SEC", "1"),
    ])
    .await;
    let mut statuses = Vec::new();
    // (one source: the brake counts the failures per source since QA-3 of the A4/A5 QA)
    let flooder = next_client_ip();
    for i in 0..30 {
        let credential = if i % 2 == 0 {
            format!("vzm_{}", "A".repeat(43 - (i % 7)))
        } else {
            token_like(i)
        };
        let request = TestRequest::new("POST", "/mcp")
            .bearer(&credential)
            .json_body(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#)
            .client_ip(&flooder);
        statuses.push(flood.send(request).await.status);
    }
    assert!(
        statuses
            .iter()
            .take(3)
            .all(|s| *s == StatusCode::UNAUTHORIZED),
        "{statuses:?}"
    );
    assert!(
        statuses.contains(&StatusCode::TOO_MANY_REQUESTS),
        "the brake never tripped: {statuses:?}"
    );
    assert!(
        !statuses.contains(&StatusCode::OK),
        "a garbage credential was served: {statuses:?}"
    );
    // the brake slows the valid client down to its probes, and serves it: it retries and gets through
    let mut served = false;
    for _ in 0..8 {
        if flood.rpc("ping", json!({})).await.status == StatusCode::OK {
            served = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(600)).await;
    }
    assert!(served, "a valid token must get through a braked endpoint");
}

/// A well-formed token that is not in the database (`vzm_` and 49 characters of the right alphabet: the 6 of the public id and the 43 of the secret).
fn token_like(i: usize) -> String {
    format!("vzm_{:0>49}", format!("x{i}-flood_{i}"))
}

// ---------------------------------------------------------------------------
// concurrency, the deadline, tenants, the audit failing
// ---------------------------------------------------------------------------

/// Concurrent calls to one server are capped: the call over the cap is answered `busy` and is NOT sent; the
/// place is given back when the call ends.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn concurrent_reads_per_server_are_capped_and_the_call_over_the_cap_is_busy_and_not_sent() {
    let rig = Rig::configured(&[("MCP_READS_PER_SERVER", "1")]).await;
    // The first call holds the only place while the agent is parked; the second is made on the first's
    // `started` row (so it meets a held place whatever the load: two `join`ed reads against an agent that
    // answered after 900 ms could meet a place that was already free again) and the agent is let go after it.
    rig.agent.stop_reading();
    let first = rig.read("/var/log/app.log");
    let second = async {
        rig.wait_for_started_row(rig.token_id).await;
        let busy = rig.read("/var/log/app.log").await;
        rig.agent.start_reading();
        busy
    };
    let (a, b) = tokio::join!(first, second);
    let mut verdicts: Vec<String> = [a, b]
        .iter()
        .map(|answer| {
            let result = result_of(answer);
            if result["isError"] == true {
                result["structuredContent"]["error"]["code"]
                    .as_str()
                    .unwrap()
                    .to_string()
            } else {
                "ok".to_string()
            }
        })
        .collect();
    verdicts.sort();
    assert_eq!(
        verdicts,
        ["busy", "ok"],
        "one call served, the other told to retry"
    );
    assert_eq!(rig.fs_commands().await, 1, "the busy call was never sent");
    let all = rig.rows().await;
    assert_eq!(all.len(), 2, "one row per call");
    let busy: Vec<&Row> = all.iter().filter(|r| r.meta["reason"] == "busy").collect();
    assert_eq!(busy.len(), 1);
    assert_eq!(busy[0].meta["status"], "error");
    let busy_body = structured(&rig.read("/var/log/app.log#slow900").await, false);
    assert_eq!(
        busy_body["kind"], "file",
        "the place was given back: the next call is served"
    );
    assert_eq!(rig.world.app.state.mcp.reads.in_flight(rig.world.server), 0);
    // the cap is per server: the same call on a second cap of 2 lets two through
    let two = Rig::configured(&[("MCP_READS_PER_SERVER", "2")]).await;
    let (c, d) = tokio::join!(
        two.read("/var/log/app.log#slow400"),
        two.read("/var/log/app.log#slow400")
    );
    assert_eq!(
        (
            result_of(&c)["isError"].clone(),
            result_of(&d)["isError"].clone()
        ),
        (json!(false), json!(false))
    );
}

/// A timeout of the agent maps to a stable error and still leaves its audit row (finished, `error`,
/// reason `timeout`, no hash); the place at the gate is given back.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_timeout_of_the_agent_is_a_stable_error_and_still_writes_its_audit_row() {
    let rig = Rig::configured(&[("MCP_TOOL_TIMEOUT_SECS", "1")]).await;
    let started = std::time::Instant::now();
    let answer = rig.read("/var/log/app.log#silent").await;
    let waited = started.elapsed();
    let body = structured(&answer, true);
    assert_eq!(body["error"]["code"], "timeout");
    assert_eq!(body["error"]["retryable"], true);
    assert!(
        waited >= Duration::from_millis(900) && waited < Duration::from_secs(10),
        "{waited:?}"
    );
    let all = rig.rows().await;
    assert_eq!(all.len(), 1, "the timed-out call has its row");
    assert_eq!(all[0].meta["status"], "error", "finished, not `started`");
    assert_eq!(all[0].meta["reason"], "timeout");
    assert!(all[0].meta["durationMs"].as_u64().unwrap() >= 900);
    assert!(all[0].meta.get("sha256").is_none() && all[0].meta.get("bytes").is_none());
    assert_eq!(rig.world.app.state.mcp.reads.in_flight(rig.world.server), 0);
    // and the next call is served
    assert_eq!(
        structured(&rig.read("/var/log/app.log").await, false)["kind"],
        "file"
    );
}

/// An agent that is not connected is its own stable word (and a retryable one), at once and not after the
/// hub's 30 s; the call still has its finished row.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_agent_that_is_not_connected_is_its_own_word_and_the_call_still_leaves_a_row() {
    let mut rig = Rig::new().await;
    rig.agent.disconnect();
    for _ in 0..100 {
        if !rig
            .world
            .app
            .state
            .agent_hub
            .is_online(rig.world.server)
            .await
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let started = std::time::Instant::now();
    let body = structured(&rig.read("/var/log/app.log").await, true);
    assert!(started.elapsed() < Duration::from_secs(10));
    assert_eq!(body["error"]["code"], "agent_unavailable");
    assert_eq!(body["error"]["retryable"], true);
    let all = rig.rows().await;
    assert_eq!(all.len(), 1);
    assert_eq!(
        (
            all[0].meta["status"].as_str(),
            all[0].meta["reason"].as_str()
        ),
        (Some("error"), Some("agent_unavailable"))
    );
    assert_eq!(rig.world.app.state.mcp.reads.in_flight(rig.world.server), 0);
}

/// Tenant isolation: a token of cluster A against a server of cluster B answers like a server that does not
/// exist, byte for byte; it never lists it, never sends it a command, and writes no id of it in a row.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_token_of_one_cluster_against_a_server_of_another_answers_like_an_unknown_server() {
    let rig = Rig::new().await;
    let world = &rig.world;
    // a grant row on the other cluster's server cannot be written, whoever asks (VEZHA-29 S-RAW-3: it was a direct call of the
    // module's `insert_grant`, which answered 0 rows; grants are now written only inside `McpStore::mint_token`, which refuses the whole
    // mint: no token, no grant, no audit row)
    let other_token = Uuid::new_v4();
    let generated = crate::mcp::token::generate().expect("a token");
    let new_token = vezha_application::mcp_store::NewToken {
        id: other_token,
        cluster_id: world.cluster,
        created_by: world.admin.id,
        name: "foreign grant".to_string(),
        prefix: generated.prefix.clone(),
        hash: generated.hash.to_vec(),
        ttl_secs: 3600,
    };
    let audit = World::admin_row(
        world.cluster,
        world.admin.id,
        "McpTokenCreate",
        Some(other_token),
    );
    let outcome = world
        .store()
        .mint_token(vezha_application::mcp_store::MintToken {
            token: &new_token,
            servers: &[world.other_server],
            max_active: 20,
            audit: &audit,
        })
        .await
        .unwrap();
    assert_eq!(
        outcome,
        vezha_application::mcp_store::MintOutcome::ServerNotFound
    );
    let written = world
        .scalar(&format!(
            "SELECT (SELECT count(*) FROM mcp_token_grants WHERE token_id = '{other_token}')::TEXT || '/' || \
                    (SELECT count(*) FROM mcp_tokens WHERE id = '{other_token}')::TEXT"
        ))
        .await;
    assert_eq!(written, "0/0");
    // and a row put there by hand (an old bug, a script), if the database lets it in, grants nothing
    let _ = world
        .client
        .batch_execute(&format!(
            "INSERT INTO mcp_token_grants (token_id, server_id, level) VALUES ('{}', '{}', 'read')",
            rig.token_id, world.other_server
        ))
        .await;
    let unknown = Uuid::new_v4();
    let foreign = rig
        .call(
            "read_file",
            json!({"server_id": world.other_server, "path": "/var/log/app.log"}),
        )
        .await;
    let missing = rig
        .call(
            "read_file",
            json!({"server_id": unknown, "path": "/var/log/app.log"}),
        )
        .await;
    assert_eq!(foreign.status, missing.status);
    assert_eq!(
        foreign.body, missing.body,
        "the same bytes for a foreign server and one that does not exist"
    );
    assert_eq!(foreign.headers, missing.headers);
    assert_eq!(error_code(&foreign), "server_not_found");
    for tool in ["list_directory", "stat_path"] {
        let args = |server: Uuid| json!({"server_id": server, "path": "/var/log"});
        let a = rig.call(tool, args(world.other_server)).await;
        let b = rig.call(tool, args(unknown)).await;
        assert_eq!(
            (a.status, a.body.clone()),
            (b.status, b.body.clone()),
            "{tool}"
        );
    }
    assert_eq!(rig.fs_commands().await, 0, "nothing was sent to either");
    // list_servers shows only the granted server of the token's own cluster
    let listed = structured(&rig.call("list_servers", json!({})).await, false);
    let ids: Vec<&str> = listed["servers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["server_id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, [world.server.to_string()]);
    // no row names the foreign server
    for row in rig.rows().await {
        assert_ne!(row.resource_id, Some(world.other_server));
        assert!(
            !row.meta
                .to_string()
                .contains(&world.other_server.to_string())
        );
    }
}

/// A server with no roots is not asked anything; a server that is granted but is not the token's cluster's
/// is covered above. `roots_not_configured` is a refusal with its own word and no command.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_server_with_no_roots_is_never_sent_a_file_command() {
    let rig = Rig::new().await;
    for roots in ["[]", "null", "[\"relative\"]"] {
        rig.world
            .exec(&format!(
                "UPDATE server_mcp_settings SET roots = '{roots}'::jsonb WHERE server_id = '{}'",
                rig.world.server
            ))
            .await;
        assert_eq!(
            error_code(&rig.read("/var/log/app.log").await),
            "roots_not_configured",
            "{roots}"
        );
    }
    assert_eq!(rig.fs_commands().await, 0);
    let servers = structured(&rig.call("list_servers", json!({})).await, false);
    assert_eq!(
        servers["servers"][0]["roots"],
        json!([]),
        "the listing says so"
    );
    // the roots that are there travel with the command, and the agent narrows to them
    rig.world.exec(&format!("UPDATE server_mcp_settings SET roots = '[\"/var/log/nginx\"]'::jsonb WHERE server_id = '{}'", rig.world.server)).await;
    assert_eq!(
        error_code(&rig.read("/var/log/app.log").await),
        "mcp_fs_denied"
    );
    assert!(
        structured(&rig.read("/var/log/nginx/access.log").await, false)["content"]
            .as_str()
            .unwrap()
            .contains("127.0.0.1")
    );
    let sent_roots: Vec<Vec<String>> = rig
        .agent
        .received()
        .iter()
        .filter_map(|r| match r {
            Received::Command {
                command_type: 37,
                params,
                ..
            } => {
                use base64::Engine as _;
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(params.get("req")?)
                    .ok()?;
                prost::Message::decode(bytes.as_slice())
                    .ok()
                    .map(|m: grpc::FsReadRequest| m.roots)
            }
            _ => None,
        })
        .collect();
    assert!(
        !sent_roots.is_empty()
            && sent_roots
                .iter()
                .all(|r| r == &["/var/log/nginx".to_string()]),
        "{sent_roots:?}"
    );
}

/// FAIL CLOSED at the START: when the audit row cannot be written the call is not sent (no command reaches the
/// agent, no content is returned, the answer is the 503 of the module). At the END (decision QA-A3-14 of the
/// orchestrator): when the outcome cannot be recorded the call stands, its result is returned and the row
/// stays `started`.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn when_the_start_row_cannot_be_written_the_call_is_not_sent_and_when_the_outcome_cannot_the_call_stands()
 {
    let rig = Rig::new().await;
    let world = &rig.world;
    world
        .exec(
            "CREATE FUNCTION mcp_refuse_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'planted audit failure'; END $$; \
             CREATE TRIGGER mcp_refuse_insert BEFORE INSERT ON audit_log FOR EACH ROW WHEN (NEW.actor_type = 'McpToken') EXECUTE FUNCTION mcp_refuse_audit();",
        )
        .await;
    for answer in [
        rig.read("/var/log/app.log").await,
        rig.call(
            "list_directory",
            json!({"server_id": world.server, "path": "/var/log"}),
        )
        .await,
        rig.call(
            "stat_path",
            json!({"server_id": world.server, "path": "/var/log/app.log"}),
        )
        .await,
        rig.call("list_servers", json!({})).await,
    ] {
        assert_eq!(
            answer.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            answer.text()
        );
        assert_eq!(answer.json()["code"], "0x00100015");
        assert!(!answer.text().contains(SECRET) && !answer.text().contains("login ok"));
    }
    assert_eq!(
        rig.fs_commands().await,
        0,
        "the call was performed although its row could not be written"
    );
    assert_eq!(
        world
            .scalar("SELECT count(*)::text FROM audit_log WHERE actor_type = 'McpToken'")
            .await,
        "0"
    );
    assert_eq!(
        world.app.state.mcp.reads.in_flight(world.server),
        0,
        "the place was given back"
    );
    world
        .exec("DROP TRIGGER mcp_refuse_insert ON audit_log")
        .await;
    // control: with the trigger gone the same call is performed and recorded
    assert_eq!(
        structured(&rig.read("/var/log/app.log").await, false)["kind"],
        "file"
    );
    assert_eq!(rig.fs_commands().await, 1);

    // the row can be written but not finished
    world
        .exec("CREATE TRIGGER mcp_refuse_update BEFORE UPDATE ON audit_log FOR EACH ROW WHEN (NEW.actor_type = 'McpToken') EXECUTE FUNCTION mcp_refuse_audit();")
        .await;
    let content = structured(&rig.read("/var/log/app.log").await, false);
    assert!(
        content["content"].as_str().unwrap().contains(SECRET),
        "the call ran and stands: its result is handed over although its outcome could not be recorded"
    );
    assert_eq!(
        rig.fs_commands().await,
        2,
        "the call ran (its row was written first)"
    );
    let stuck: Vec<Row> = rig
        .rows()
        .await
        .into_iter()
        .filter(|r| r.meta["status"] == "started")
        .collect();
    assert_eq!(
        stuck.len(),
        1,
        "the row of a call whose end could not be recorded stays `started`: outcome unknown"
    );
    assert_eq!(world.app.state.mcp.reads.in_flight(world.server), 0);
}

/// TL-A3-02: a cluster has a ceiling of tool calls a day: the next is a 429 with its own code and the time to the
/// end of the day, one `limited` row a minute, and nothing is sent; requests that are not tool calls (ping,
/// tools/list) are not counted; a second token of the same cluster shares the ceiling.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_cluster_has_a_daily_ceiling_of_tool_calls_that_all_its_tokens_share() {
    let rig = Rig::configured(&[("MCP_DAILY_CALLS_PER_CLUSTER", "3")]).await;
    for _ in 0..4 {
        assert_eq!(rig.rpc("ping", json!({})).await.status, StatusCode::OK);
        assert_eq!(
            rig.rpc("tools/list", json!({})).await.status,
            StatusCode::OK
        );
    }
    for _ in 0..2 {
        assert!(
            !rig.read("/var/log/app.log").await.json()["result"]["isError"]
                .as_bool()
                .unwrap()
        );
    }
    let (second, _) = rig.world.mint(&rig.world.admin, &[rig.world.server]).await;
    let as_second = |tool: &str| {
        let body = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":tool,"arguments":{}}});
        TestRequest::new("POST", "/mcp")
            .bearer(second.expose())
            .json_body(&body.to_string())
            .client_ip(&next_client_ip())
    };
    assert_eq!(
        rig.send(as_second("list_servers")).await.status,
        StatusCode::OK,
        "the third call of the day"
    );
    let limited = rig.send(as_second("list_servers")).await;
    assert_eq!(
        limited.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        limited.text()
    );
    assert_eq!(limited.json()["code"], "0x00100050");
    let wait: u64 = limited
        .header("retry-after")
        .expect("Retry-After")
        .parse()
        .unwrap();
    assert!((1..=86_400).contains(&wait));
    let refused = rig.read("/var/log/app.log").await;
    assert_eq!(
        refused.status,
        StatusCode::TOO_MANY_REQUESTS,
        "the first token shares the ceiling"
    );
    assert_eq!(
        rig.fs_commands().await,
        2,
        "nothing was sent for a call over the ceiling"
    );
    let all = rig.rows().await;
    let limited_rows: Vec<&Row> = all
        .iter()
        .filter(|r| r.meta["status"] == "limited")
        .collect();
    assert_eq!(
        limited_rows.len(),
        2,
        "one `limited` row a minute per token"
    );
    assert!(
        limited_rows
            .iter()
            .all(|r| r.meta["reason"] == "daily_limit")
    );
    assert_eq!(
        all.iter().filter(|r| r.meta["status"] == "ok").count(),
        3,
        "three calls were performed"
    );
    // pings and listings still work: the ceiling is on tool calls
    assert_eq!(
        rig.rpc("tools/list", json!({})).await.status,
        StatusCode::OK
    );
}

/// TL-A3-05, chaos: the token is revoked (and, in a second call, the server switched off) WHILE the agent is
/// answering. The command was sent (the decision was good when it was), but no bytes are handed over: the
/// answer is the refusal of the rule, the row says `denied` with its word and carries no hash.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_token_revoked_or_a_server_switched_off_during_the_agent_wait_gets_no_bytes() {
    let rig = Rig::new().await;
    let world = &rig.world;
    // a token of its own for each case (a revoked token stays revoked)
    let (doomed, doomed_id) = world.mint(&world.admin, &[world.server]).await;
    // The agent is parked (it does not read its stream) from the moment the call is made until the chaos has
    // happened: the call waits for the agent for as long as the test wants, and the change lands DURING that
    // wait on a signal the test can see (the call's `started` row: the decision was good and the command is on
    // its way), never after a fixed time that a loaded host can lose. (This replaces a `sleep(300 ms)` against
    // an agent that answered after 900 ms: a call slower than 300 ms to be authorized met a token that was
    // already revoked, and a revoke slower than the answer met bytes already handed over.)
    let slow_read = |token: &str| {
        let body = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{
            "server_id": world.server, "path": "/var/log/app.log"}}});
        TestRequest::new("POST", "/mcp")
            .bearer(token)
            .json_body(&body.to_string())
            .client_ip(&next_client_ip())
    };
    rig.agent.stop_reading();
    let revoke_midway = async {
        rig.wait_for_started_row(doomed_id).await;
        world.revoke(world.cluster, doomed_id, "chaos").await;
        rig.agent.start_reading();
    };
    let (answer, ()) = tokio::join!(rig.send(slow_read(doomed.expose())), revoke_midway);
    assert_eq!(
        rig.fs_commands().await,
        1,
        "the command was sent while the token was good"
    );
    let body = structured(&answer, true);
    assert_eq!(body["error"]["code"], "token_revoked");
    assert!(
        !answer.text().contains(SECRET) && !answer.text().contains("login ok"),
        "no bytes"
    );
    let row = rig
        .rows()
        .await
        .into_iter()
        .find(|r| r.meta["tokenId"] == doomed_id.to_string() && r.meta["tool"] == "read_file")
        .expect("the call has its row");
    assert_eq!(
        (row.meta["status"].as_str(), row.meta["reason"].as_str()),
        (Some("denied"), Some("token_revoked"))
    );
    assert!(row.meta.get("sha256").is_none() && row.meta.get("bytes").is_none());

    // the mode switched off during the wait
    rig.agent.stop_reading();
    let switch_off = async {
        rig.wait_for_started_row(rig.token_id).await;
        world
            .exec(&format!(
                "UPDATE server_mcp_settings SET mode = 'off' WHERE server_id = '{}'",
                world.server
            ))
            .await;
        rig.agent.start_reading();
    };
    let (answer, ()) = tokio::join!(rig.send(slow_read(&rig.token)), switch_off);
    assert_eq!(error_code(&answer), "mode_off");
    assert!(!answer.text().contains(SECRET));
    world
        .exec(&format!(
            "UPDATE server_mcp_settings SET mode = 'read' WHERE server_id = '{}'",
            world.server
        ))
        .await;
    // control: with nothing changing during the wait the same call returns its bytes
    let served = structured(&rig.send(slow_read(&rig.token)).await, false);
    assert!(served["content"].as_str().unwrap().contains(SECRET));
}

/// R6: neither the content of a file, nor its base64, nor the request, nor a token reaches a log line, in the
/// backend or in the hub, on any of the paths (a read, a refusal, an error of the agent, a timeout).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn neither_the_content_of_a_file_nor_a_token_reaches_a_log_line() {
    use crate::auth_db_outage_tests::LogBuffer;
    use base64::Engine as _;
    let rig = Rig::configured(&[("MCP_TOOL_TIMEOUT_SECS", "1")]).await;
    let buffer = LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buffer.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    let secret_file = tree_bytes("/var/log/app.log");
    assert!(
        !rig.read("/var/log/app.log").await.json()["result"]["isError"]
            .as_bool()
            .unwrap()
    );
    let _ = rig.read("/etc/outside.conf").await;
    let _ = rig.read("/var/log/app.log#bodycode99").await;
    let _ = rig.read("/var/log/app.log#wronghash").await;
    let _ = rig.read("/var/log/app.log#silent").await;
    let _ = rig
        .call(
            "list_directory",
            json!({"server_id": rig.world.server, "path": "/var/log"}),
        )
        .await;
    let _ = rig
        .call(
            "read_file",
            json!({"server_id": Uuid::new_v4(), "path": "/var/log/app.log"}),
        )
        .await;
    drop(guard);
    let logged = buffer.text();
    assert!(
        !logged.is_empty(),
        "the capture saw nothing: it proves nothing"
    );
    let b64 = base64::engine::general_purpose::STANDARD.encode(&secret_file);
    let b64_request = {
        let request = grpc::FsReadRequest {
            path: "/var/log/app.log".into(),
            offset: 0,
            length: 32768,
            allow_binary: false,
            roots: vec!["/var/log".into()],
        };
        base64::engine::general_purpose::STANDARD.encode(prost::Message::encode_to_vec(&request))
    };
    for needle in [
        SECRET,
        "CANARY25",
        "sk_live",
        "login ok",
        &b64[..40],
        &b64_request[..30],
        rig.token.as_str(),
        &rig.token[4..],
        &hex::encode(Sha256::digest(rig.token.as_bytes())),
        &sha(&secret_file),
    ] {
        assert!(!logged.contains(needle), "a log line holds `{needle}`");
    }
}

// ---------------------------------------------------------------------------
// VEZHA-25 hardening batch: TL-V25-05 (the byte budget) and TL-V25-04 (the metrics)
// ---------------------------------------------------------------------------

/// The bytes the token of `rig` could still read right now.
fn bytes_left(rig: &Rig) -> u64 {
    rig.world
        .app
        .state
        .mcp
        .tokens
        .read_bytes_left(rig.token_id, std::time::Instant::now())
}

/// TL-V25-05: the byte budget is charged by the bytes the client was HANDED, not by the length it asked
/// for. A read reserves the length asked (so one the budget cannot cover is refused before it is sent) and
/// settles by what came back: a 100-byte file costs 100 bytes, not the 32 KiB default; a call that failed at
/// the agent and one that was refused by the daily ceiling after the reservation cost nothing. (The bucket
/// refills a little while the test runs: the tolerance below is far under the 32 768 bytes the old charge
/// would have left missing.)
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tl_the_byte_budget_is_charged_by_the_bytes_returned_and_a_refused_or_failed_call_burns_nothing()
 {
    const CAP: u64 = 1_000_000;
    let rig = Rig::configured(&[
        ("MCP_READ_BYTES_PER_HOUR", "1000000"),
        ("MCP_DAILY_CALLS_PER_CLUSTER", "3"),
    ])
    .await;
    assert_eq!(bytes_left(&rig), CAP);
    let small = tree_bytes("/var/log/app.log").len() as u64;
    assert!(small < 2_000, "the fixture is a small file");

    // a small file asked with the default length (32 KiB): it costs its own size
    let read = rig.read("/var/log/app.log").await;
    assert_eq!(structured(&read, false)["bytes"], small);
    let after_small = bytes_left(&rig);
    assert!(
        (CAP - small..=CAP - small + 1_000).contains(&after_small),
        "a {small}-byte file left {after_small} of {CAP}"
    );

    // 600 bytes of a long file, asked for exactly: 600
    let read = rig
        .call(
            "read_file",
            json!({"server_id": rig.world.server, "path": BIG_PATH, "length": 600}),
        )
        .await;
    assert_eq!(structured(&read, false)["bytes"], 600);
    let after_big = bytes_left(&rig);
    assert!(
        (CAP - small - 600..=CAP - small - 600 + 1_000).contains(&after_big),
        "{after_big}"
    );

    // a read the agent refuses (no such file) hands nothing over and costs nothing (the third call of the day)
    let missing = rig.read("/var/log/no-such-file.log").await;
    assert_eq!(
        structured(&missing, true)["error"]["code"],
        "mcp_fs_not_found"
    );
    let after_missing = bytes_left(&rig);
    assert!(
        after_missing >= after_big && after_missing <= after_big + 1_000,
        "a failed call burnt bytes: {after_big} -> {after_missing}"
    );

    // the ceiling of the day is spent: the fourth read is refused AFTER its bytes were reserved, and burns none
    let refused = rig
        .call(
            "read_file",
            json!({"server_id": rig.world.server, "path": BIG_PATH, "length": 200_000}),
        )
        .await;
    assert_eq!(
        refused.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        refused.text()
    );
    assert_eq!(refused.json()["code"], "0x00100050");
    let after_refused = bytes_left(&rig);
    assert!(
        after_refused >= after_missing && after_refused <= after_missing + 1_000,
        "a refused call burnt bytes: {after_missing} -> {after_refused}"
    );
}

/// TL-V25-04: the series of the module in the scrape of the platform administrator, after real calls. The
/// numbers are those of THIS state's handle (not a process-global counter); the scrape is checked for the
/// names, the closed label values and for the absence of anything a series must not hold.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tl_the_module_exports_its_series_and_they_hold_no_secret_path_or_id() {
    let rig = Rig::configured(&[
        ("MCP_CALLS_PER_MIN", "12"),
        ("MCP_DAILY_CALLS_PER_CLUSTER", "3"),
        ("MCP_READ_BYTES_PER_HOUR", "1000"),
        ("MCP_INVALID_TOKENS_PER_MIN", "3"),
        ("MCP_BRAKED_LOOKUPS_PER_SEC", "1"),
    ])
    .await;
    let mcp = &rig.world.app.state.mcp.metrics;
    let read = |length: u32| {
        rig.call(
            "read_file",
            json!({"server_id": rig.world.server, "path": BIG_PATH, "length": length}),
        )
    };
    // two performed reads: an intent row each, two `ok`
    assert_eq!(read(100).await.status, StatusCode::OK);
    assert_eq!(read(100).await.status, StatusCode::OK);
    assert_eq!(mcp.calls_of("ok"), 2);
    assert_eq!(mcp.audit_rows_of("started"), 2);
    // a call over the byte budget: 429, one refusal by `byte_budget`, a `denied` call, and a row
    let over = read(5_000).await;
    assert_eq!(
        over.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        over.text()
    );
    assert_eq!(mcp.refusals_of("byte_budget"), 1);
    assert_eq!(mcp.calls_of("denied"), 1);
    assert_eq!(mcp.audit_rows_of("denied"), 1);
    // the same refusal again inside the minute: counted as a call, its row held back by the coalescer
    let again = read(5_000).await;
    assert_eq!(again.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(mcp.refusals_of("byte_budget"), 2);
    assert_eq!(mcp.calls_of("denied"), 2);
    assert_eq!(
        mcp.audit_rows_of("denied"),
        1,
        "the second row was held back"
    );
    assert_eq!(mcp.coalesced_total(), 1);
    // the third call of the day goes through, the fourth is refused by the ceiling of the cluster
    assert_eq!(read(100).await.status, StatusCode::OK);
    let ceiling = read(100).await;
    assert_eq!(
        ceiling.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        ceiling.text()
    );
    assert_eq!(ceiling.json()["code"], "0x00100050");
    assert_eq!(mcp.refusals_of("daily_ceiling"), 1);
    assert_eq!(mcp.calls_of("limited"), 1);
    // the token's own calls a minute (12, eight are spent): pings until the limit answers
    let mut limited = false;
    for _ in 0..8 {
        if rig.rpc("ping", json!({})).await.status == StatusCode::TOO_MANY_REQUESTS {
            limited = true;
            break;
        }
    }
    assert!(limited, "the per-token limit never answered");
    assert!(mcp.refusals_of("token_rate") >= 1);
    // a flood of credentials that are not tokens from one source: the brake answers
    let flooder = next_client_ip();
    for i in 0..8 {
        let request = TestRequest::new("POST", "/mcp")
            .bearer(&format!("vzm_{:0>49}", format!("flood{i}")))
            .json_body(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#)
            .client_ip(&flooder);
        let _ = rig.send(request).await;
    }
    assert!(mcp.refusals_of("brake") >= 1, "the brake never answered");

    // a call whose end was never recorded: a `started` row of ten minutes ago, which the scrape counts
    rig.world
        .exec(&format!(
            "INSERT INTO audit_log (cluster_id, actor_type, actor_id, action, resource_type, metadata, created_at) \
             VALUES ('{}', 'McpToken', '{}', 'McpCall', 'Server', '{{\"status\":\"started\",\"tool\":\"read_file\"}}', NOW() - interval '10 minutes')",
            rig.world.cluster, rig.world.owner.id
        ))
        .await;
    let admin = rig
        .world
        .app
        .stub
        .mint(&crate::oidc_stub::TokenSpec::user("metrics-admin@vezha.test").admin());
    let scraped = rig
        .world
        .app
        .fetch(TestRequest::new("GET", "/metrics").bearer(&admin))
        .await;
    assert_eq!(scraped.status, StatusCode::OK, "{}", scraped.text());
    let text = scraped.text();
    for family in [
        "vezha_mcp_calls_total{outcome=\"ok\"} 3",
        "vezha_mcp_audit_rows_total{status=\"started\"} 3",
        "vezha_mcp_refusals_total{cause=\"daily_ceiling\"} 1",
        "vezha_mcp_denials_coalesced_total ",
        "vezha_mcp_calls_unfinished 1",
    ] {
        assert!(
            text.lines().any(|l| l.starts_with(family)),
            "missing `{family}` in the scrape:\n{text}"
        );
    }
    assert_eq!(mcp.unfinished_rows(), 1);
    // nothing a series must not hold: not the token, the server, the cluster, a path or an address
    let mcp_lines: String = text
        .lines()
        .filter(|l| l.contains("vezha_mcp_"))
        .collect::<Vec<_>>()
        .join("\n");
    for secret in [
        rig.token.as_str(),
        &rig.token[4..],
        &rig.world.server.to_string(),
        &rig.world.cluster.to_string(),
        &rig.token_id.to_string(),
        "/var/log",
        "127.0.0.1",
    ] {
        assert!(
            !mcp_lines.contains(secret),
            "a series holds `{secret}`:\n{mcp_lines}"
        );
    }
}

/// TL-V25-04: the retention worker records the duration of its run on the `Mcp` rows and the rows it removed
/// on the handle it was given (the business API installs the one of its state; a process that did not records
/// nothing). The sink is process-wide, so only `>=` is asserted: other tests of the process run the retention
/// too.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tl_the_retention_records_the_run_on_the_mcp_rows_on_the_installed_handle() {
    use crate::audit_retention::RunLimits;
    use crate::audit_retention_test_support::run_once;
    let sink = crate::metrics::McpMetrics::default();
    crate::metrics::install_mcp_retention_sink(sink.clone());
    let world = World::create().await;
    world
        .exec(&format!(
            "INSERT INTO audit_log (cluster_id, actor_type, actor_id, action, resource_type, created_at) \
             SELECT '{}', 'McpToken', '{}', 'McpCall', 'Server', NOW() - interval '200 days' FROM generate_series(1, 12)",
            world.cluster, world.owner.id
        ))
        .await;
    let outcome = run_once(
        &world.client,
        30,
        &RunLimits {
            batch_rows: 5,
            max_rows_per_run: 1_000,
            pause: Duration::ZERO,
            statement_timeout: Duration::from_secs(30),
        },
    )
    .await;
    assert!(outcome.deleted >= 12, "{outcome:?}");
    assert!(sink.retention_seconds_of_last_run() > 0.0);
    assert!(sink.retention_deleted_total() >= 12);
}
