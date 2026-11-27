//! VEZHA-33 F2 QA: the REAL binary, `MODE=business-api`, over a database it can reach (a database
//! created for the test on the disposable Postgres of `VEZHA_TEST_DATABASE_URL`, dropped at the
//! end): it comes up on an existing schema, answers `/api/health` 200 `ok`, and starts the embedded
//! gRPC ingress (which the in-memory start used to skip: a start that never listens on its gRPC
//! port is a production outage of the agents). Database tier (`#[ignore]`).

use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn free_port() -> u16 {
    let probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind a probe port");
    probe.local_addr().expect("probe address").port()
}

fn listening(port: u16) -> bool {
    TcpStream::connect_timeout(
        &SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        Duration::from_millis(500),
    )
    .is_ok()
}

/// A minimal HTTP/1.0 GET (no client crate needed): the status line and the body.
fn get(port: u16, path: &str) -> Option<(String, String)> {
    use std::io::{Read, Write};
    let mut stream = TcpStream::connect_timeout(
        &SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        Duration::from_secs(2),
    )
    .ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    write!(stream, "GET {path} HTTP/1.0\r\nHost: localhost\r\n\r\n").ok()?;
    let mut text = String::new();
    stream.read_to_string(&mut text).ok()?;
    let (head, body) = text.split_once("\r\n\r\n")?;
    Some((head.lines().next()?.to_string(), body.to_string()))
}

#[test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
fn qa_business_api_with_a_database_comes_up_answers_health_ok_and_listens_on_its_grpc_port() {
    let admin_url = std::env::var("VEZHA_TEST_DATABASE_URL").expect("VEZHA_TEST_DATABASE_URL");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let name = format!(
        "vezha_qa_f2_bin_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let (client, connection) = runtime
        .block_on(tokio_postgres::connect(&admin_url, tokio_postgres::NoTls))
        .expect("connect to the disposable Postgres");
    runtime.spawn(async move {
        let _ = connection.await;
    });
    runtime
        .block_on(client.batch_execute(&format!("CREATE DATABASE {name}")))
        .expect("create the database of the test");
    // the same server, the new database: replace the path of the URL
    let (prefix, _) = admin_url.rsplit_once('/').expect("a URL with a database");
    let business_url = format!("{prefix}/{name}");

    let (http_port, grpc_port) = (free_port(), free_port());
    let mut child = Command::new(env!("CARGO_BIN_EXE_vezha-backend"))
        .env_clear()
        .env("MODE", "business-api")
        .env("OIDC_ISSUER_URL", "http://127.0.0.1:9/realms/vezha")
        .env("OIDC_CLIENT_ID", "vezha")
        .env("KEYCLOAK_ADMIN", "admin")
        .env("KEYCLOAK_ADMIN_PASSWORD", "placeholder")
        .env("ConnectionStrings__BusinessDb", &business_url)
        .env("ASPNETCORE_URLS", format!("http://127.0.0.1:{http_port}"))
        .env("VEZHA_GRPC_PORT", grpc_port.to_string())
        .env("RUST_LOG", "info")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start the backend binary");

    let result = std::panic::catch_unwind(|| {
        let deadline = Instant::now() + Duration::from_secs(90);
        let (mut health, mut grpc) = (None, false);
        while Instant::now() < deadline {
            health = get(http_port, "/api/health");
            grpc = listening(grpc_port);
            if health.is_some() && grpc {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        let (status, body) = health.expect("the API answered");
        assert!(status.contains("200"), "health status: {status}");
        assert_eq!(body, "ok");
        assert!(
            grpc,
            "the embedded gRPC ingress does not listen on {grpc_port}"
        );
    });

    child.kill().ok();
    child.wait().ok();
    runtime
        .block_on(client.batch_execute(&format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)")))
        .expect("drop the database of the test");
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}
