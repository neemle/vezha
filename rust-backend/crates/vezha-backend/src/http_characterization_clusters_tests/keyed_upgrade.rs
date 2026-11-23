//! VEZHA-210 (BERSERK stage 2, round 2): the agent upgrade command handed to an agent on ANOTHER
//! node is signed. `upgrade_agent` publishes `vezha.cmd.<server>` itself (it does not wait for an
//! answer), so it is a publish site of its own; the process-wide key makes the real test a CHILD
//! process (see `nats_keyed_tests`), this parent runs it. The same child checks the unkeyed wire:
//! the keyed run is the only one that can see an envelope, and the plain one is covered by the
//! rest of the suite.

use axum::http::StatusCode;

use super::{SUITE, UPGRADE};
use crate::characterization::{
    Env, TestDirs, Who, assert_clean_environment, build_database_app, call,
};

#[test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
fn keyed_upgrade_over_nats_is_signed() {
    crate::nats_keyed_tests::run_child(
        "http_characterization_clusters_tests::keyed_upgrade::child::upgrade",
        &[],
    );
}

mod child {
    use super::*;
    use crate::nats_auth::{self, NatsAuth};
    use crate::nats_keyed_tests::{install_key, is_child, peer};

    #[tokio::test]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn upgrade() {
        if !is_child() {
            return;
        }
        install_key();
        assert_clean_environment();
        let built = build_database_app(&SUITE, Env::NatsAgentBinary, &TestDirs::create()).await;
        let server = built.fixture.as_ref().expect("a fixture").id("server_id");
        let response = call(&built, Some(Who::Owner), "POST", UPGRADE, None).await;
        assert_eq!(response.status, StatusCode::ACCEPTED, "{}", response.text());

        let subject = format!("vezha.cmd.{server}");
        let stub = built.nats.as_ref().expect("the NATS stub");
        // the publish is queued in the client: wait until the stub has received it
        crate::alert_pipeline::wait_until("the upgrade command on NATS", || {
            !stub.published_on(&subject).is_empty()
        })
        .await;
        let published = stub.published_on(&subject);
        assert_eq!(published.len(), 1, "one command was handed to NATS");
        let wire = &published[0].payload;
        assert!(
            wire.starts_with(nats_auth::ENVELOPE_MAGIC),
            "the upgrade command is an envelope, not a bare JSON object"
        );
        // the agent side verifies it (the key, the subject) and finds command 19
        let plain = peer()
            .verify(&subject, wire)
            .expect("a message the ingress node can verify");
        let json: serde_json::Value = serde_json::from_slice(plain).expect("the payload is JSON");
        assert_eq!(json["command_type"], 19, "COMMAND_TYPE_UPGRADE_AGENT");
        assert!(
            json["params"]["expected_sha256"]
                .as_str()
                .is_some_and(|s| s.len() == 64),
            "{json}"
        );
        // bound to the subject: another agent's subject does not accept it, nor does another key
        assert!(
            NatsAuth::new(vec![7u8; 32])
                .verify(&format!("vezha.cmd.{}", uuid::Uuid::new_v4()), wire)
                .is_err()
        );
        assert!(NatsAuth::new(vec![9u8; 32]).verify(&subject, wire).is_err());
        assert!(published[0].reply.is_none(), "fire and forget: no inbox");
    }
}
