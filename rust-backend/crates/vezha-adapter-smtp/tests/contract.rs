//! The contract suites of the `Mailer` port (`port_contract_mailer`, `port_contract_mailer_delivery`, the very text the in-memory double passes in
//! the plain tier) run against `SmtpMailer` over the recording server, in clear and through STARTTLS. `#[ignore]`d like every test that opens a
//! socket (scripts/ci/adapter-smtp-tests.sh runs them and checks that every listed test passed).

mod support;

use support::{Script, Server, delivered, mailer, plain_settings, tls_server, tls_settings};
use vezha_application::testing::{
    port_contract_mailer, port_contract_mailer_delivery, port_contract_mailer_hostile_input,
};

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn the_adapter_passes_the_mailer_contract_in_clear() {
    let server = Server::start(Script::open()).await;
    let mailer = mailer(plain_settings(&server));
    port_contract_mailer(&mailer, "someone@example.test").await;
    assert_eq!(
        server.received().len(),
        1,
        "only the valid mail of the contract reached the relay"
    );
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn the_adapter_passes_the_delivery_contract_in_clear() {
    let server = Server::start(Script::open()).await;
    let mailer = mailer(plain_settings(&server));
    let outbox = || delivered(&server);
    port_contract_mailer_delivery(&mailer, "someone@example.test", &outbox).await;
    assert_eq!(
        server.received().len(),
        2,
        "the two valid mails of the suite, once each"
    );
    // the suite does not assume an empty outbox
    port_contract_mailer_delivery(&mailer, "someone@example.test", &outbox).await;
    assert_eq!(server.received().len(), 4);
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn the_adapter_passes_the_mailer_contract_through_starttls() {
    let (server, ca) = tls_server(|_| {}).await;
    let mailer = mailer(tls_settings(&server, &ca));
    port_contract_mailer(&mailer, "someone@example.test").await;
    assert_eq!(server.received().len(), 1);
    assert!(server.received()[0].tls, "the mail went inside TLS");
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn the_adapter_passes_the_hostile_input_contract_in_clear_and_through_starttls() {
    let server = Server::start(Script::open()).await;
    let m = mailer(plain_settings(&server));
    let outbox = || delivered(&server);
    port_contract_mailer_hostile_input(&m, "someone@example.test", &outbox).await;
    assert_eq!(
        server.received().len(),
        1,
        "one mail: the one with the odd subject"
    );
    assert_eq!(
        server.received()[0].rcpts,
        ["RCPT TO:<someone@example.test>"],
        "and one recipient"
    );

    let (server, ca) = tls_server(|_| {}).await;
    let m = mailer(tls_settings(&server, &ca));
    let outbox = || delivered(&server);
    port_contract_mailer_hostile_input(&m, "someone@example.test", &outbox).await;
    assert_eq!(server.received().len(), 1);
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn the_adapter_passes_the_delivery_contract_through_starttls() {
    let (server, ca) = tls_server(|_| {}).await;
    let mailer = mailer(tls_settings(&server, &ca));
    let outbox = || delivered(&server);
    port_contract_mailer_delivery(&mailer, "someone@example.test", &outbox).await;
    assert_eq!(server.received().len(), 2);
    assert!(server.received().iter().all(|r| r.tls));
}
