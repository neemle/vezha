//! VEZHA-210 BERSERK stage 2: the signing and verifying sites of the hub, with a key.
//!
//! `relay_tunnel_to_nats` (an agent frame for a relayed session), `publish_closed_batch` (the end of
//! an agent's stream), `push_collection_config` (the business API's config push) and the config
//! subscriber of the ingress (`run_nats_config_sub`) read the process-wide authentication, so each
//! test runs in a child process that installs a key (see `crate::nats_keyed_tests`).

use super::*;
use crate::nats_auth::ENVELOPE_MAGIC;
use crate::nats_keyed_tests::{install_key, is_child, peer, run_child};

#[test]
fn keyed_relayed_frames_and_closed_messages_are_signed() {
    run_child(
        "grpc_modes::tunnel_closed_tests::keyed::child::relay_and_closed",
        &[],
    );
}

#[test]
fn keyed_config_push_is_signed() {
    run_child(
        "grpc_modes::tunnel_closed_tests::keyed::child::config_push",
        &[],
    );
}

#[test]
fn keyed_config_subscriber_drops_a_forged_push_and_takes_a_signed_one() {
    run_child(
        "grpc_modes::tunnel_closed_tests::keyed::child::config_subscriber",
        &[],
    );
}

mod child {
    use super::*;

    /// A relayed session's frame and the closed message at the end of the stream go out as
    /// envelopes the browser node can verify.
    #[tokio::test]
    async fn relay_and_closed() {
        if !is_child() {
            return;
        }
        install_key();
        let rig = rig().await;
        let agent = rig.connect().await;
        let sess = session();
        rig.ask(&agent, &sess, "start-terminal").await;
        rig.frame(&agent, &sess, b"typed by the agent").await;
        let prefix = format!("vezha.tunnel-out.{sess}.");
        wait_until("the relayed frame", || {
            !rig.stub.published_on(&prefix).is_empty()
        })
        .await;
        let frame = rig.stub.published_on(&prefix).remove(0);
        assert!(
            frame.payload.starts_with(ENVELOPE_MAGIC),
            "the relayed frame is an envelope: {:?}",
            frame.subject
        );
        assert_eq!(
            peer().verify(&frame.subject, &frame.payload),
            Ok(&b"typed by the agent"[..])
        );

        rig.end(&agent).await;
        let closed = rig.wait_closed(1).await;
        let closed = &closed[0];
        assert_eq!(closed.subject, closed_subject(&sess, agent.id));
        assert!(
            closed.payload.starts_with(ENVELOPE_MAGIC),
            "the closed message is signed (an empty body is signed too)"
        );
        assert_eq!(
            peer().verify(&closed.subject, &closed.payload),
            Ok(&b""[..])
        );
    }

    /// The business API's push to an agent on another node is a signed message.
    #[tokio::test]
    async fn config_push() {
        if !is_child() {
            return;
        }
        install_key();
        let rig = rig().await;
        let server_id = Uuid::new_v4();
        rig.hub
            .set_nats_for_config(rig.nats.clone().expect("a client"))
            .await;
        rig.hub.push_collection_config(server_id).await;
        let subject = format!("vezha.config.{server_id}");
        wait_until("the config push", || {
            !rig.stub.published_on(&subject).is_empty()
        })
        .await;
        let push = rig.stub.published_on(&subject).remove(0);
        assert!(push.payload.starts_with(ENVELOPE_MAGIC));
        let plain = peer()
            .verify(&subject, &push.payload)
            .expect("verifies on its subject");
        let json: serde_json::Value = serde_json::from_slice(plain).expect("json");
        assert!(json["active_collectors"].is_array(), "{json}");
        assert!(json["process_entry_limit"].is_number(), "{json}");
    }

    /// The ingress side drops an unsigned push (nothing is cached for the server), and takes a
    /// signed one.
    #[tokio::test]
    async fn config_subscriber() {
        if !is_child() {
            return;
        }
        install_key();
        let rig = rig().await;
        let server_id = Uuid::new_v4();
        let cancel = tokio_util::sync::CancellationToken::new();
        let task = tokio::spawn(run_nats_config_sub(
            rig.nats.clone().expect("a client"),
            rig.hub.clone(),
            server_id,
            cancel.clone(),
        ));
        let subject = format!("vezha.config.{server_id}");
        wait_until("the subscription", || {
            rig.stub.subscriptions().contains(&subject)
        })
        .await;
        let push = br#"{"active_collectors":[1],"process_entry_limit":77}"#;
        let rejected = || crate::nats_auth::global().expect("keyed").rejected();

        // unsigned, then signed with another key: both dropped, nothing cached
        rig.stub.inject(&subject, push);
        wait_until("the unsigned push to be refused", || rejected() >= 1).await;
        rig.stub.inject(
            &subject,
            &crate::nats_auth::NatsAuth::new(vec![9u8; 32]).sign(&subject, push),
        );
        wait_until("the wrongly signed push to be refused", || rejected() >= 2).await;
        assert!(
            rig.hub
                .remote_on_demand
                .read()
                .await
                .get(&server_id)
                .is_none(),
            "a forged push changed the cached config"
        );

        // the signed one is taken
        rig.stub.inject(&subject, &peer().sign(&subject, push));
        crate::alert_pipeline::wait_for("the signed push to be cached", || async {
            rig.hub
                .remote_on_demand
                .read()
                .await
                .get(&server_id)
                .is_some_and(|cached| cached.process_entry_limit == 77)
        })
        .await;
        cancel.cancel();
        let _ = task.await;
    }
}
