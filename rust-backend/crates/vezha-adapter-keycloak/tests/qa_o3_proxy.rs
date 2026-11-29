//! VEZHA-36 O3 QA: the system proxy variables. The adapter's client is reqwest's default one, which READS `HTTP_PROXY` / `HTTPS_PROXY` /
//! `ALL_PROXY` / `NO_PROXY` when it is built (the reference code's client does too): with such a variable set and no `NO_PROXY` entry
//! for the identity provider, every exchange (the client secret and the password of the token endpoints, the admin bearer token) goes
//! THROUGH the proxy. That is reference parity, not a regression, and the stack sets no proxy variable; it is pinned here so that
//! the day a deployment sets one the consequence is known (list the provider in `NO_PROXY`).
//!
//! The environment of a process cannot be changed safely from a test (`set_var` is `unsafe` and the other tests of the binary read
//! it), so the test starts a CHILD process of its own binary with the variable set, and the child makes the call.

mod common;

use std::process::Command;

use common::{Reply, Server, identity_with};
use serde_json::json;
use vezha_adapter_keycloak::KeycloakSettings;
use vezha_application::IdentityAdmin;

const CHILD: &str = "QA_O3_PROXY_CHILD";
const SECRET: &str = "qa-proxy-service-secret";

/// What the child does: one admin-token call to a provider that only the proxy can reach (a `.invalid` name).
#[tokio::test]
async fn child_probe() {
    if std::env::var(CHILD).is_err() {
        return;
    }
    let mut settings = KeycloakSettings::new(
        "http://keycloak.proxy-test.invalid:8080/realms/vezha",
        "vezha-api",
    );
    settings.service_client_id = Some("vezha-service".to_string());
    settings.service_client_secret = Some(SECRET.to_string());
    settings.http_timeout = std::time::Duration::from_secs(5);
    let idp = identity_with(settings);
    let _ = idp.admin_token().await;
}

fn run_child(proxy: &Server, extra: &[(&str, &str)]) {
    let mut command = Command::new(std::env::current_exe().expect("this binary"));
    command
        .args([
            "--exact",
            "child_probe",
            "--nocapture",
            "--test-threads",
            "1",
        ])
        .env(CHILD, "1")
        .env("HTTP_PROXY", proxy.origin())
        .env("http_proxy", proxy.origin())
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .env_remove("ALL_PROXY")
        .env_remove("all_proxy");
    for (k, v) in extra {
        command.env(k, v);
    }
    let output = command.output().expect("the child ran");
    assert!(
        output.status.success(),
        "the child failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pinned_the_proxy_variables_are_honoured_and_no_proxy_takes_a_host_out() {
    let proxy = Server::start(|_| Reply::json(200, &json!({"access_token": "via-proxy"}))).await;
    run_child(&proxy, &[]);
    let seen = proxy.requests();
    assert_eq!(seen.len(), 1, "the call went through the proxy: {seen:?}");
    assert_eq!(
        seen[0].target,
        "http://keycloak.proxy-test.invalid:8080/realms/vezha/protocol/openid-connect/token",
        "a proxy is sent the absolute URI"
    );
    assert_eq!(
        seen[0].form_map().get("client_secret").map(String::as_str),
        Some(SECRET),
        "the client secret is in the body the proxy receives"
    );

    // the same call with the provider in NO_PROXY never reaches the proxy (it fails on the name, which cannot be resolved)
    let proxy = Server::start(|_| Reply::json(200, &json!({"access_token": "via-proxy"}))).await;
    run_child(&proxy, &[("NO_PROXY", ".invalid")]);
    assert_eq!(proxy.count(), 0, "{:?}", proxy.requests());
}
