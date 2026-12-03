//! The contract suites: `port_contract_<port>(implementation, fixtures)`, the checks every implementation of a port must pass
//! (VEZHA-36 AC3). Each runs against the in-memory double in this crate's tests and is meant to run, unchanged, against the
//! real adapter in the adapter's own tests (with the adapter's protocol stub or a disposable server behind it): a double
//! and an adapter that disagree on one of these lines is a bug in one of them.
//!
//! The suites are `async fn`s that panic on a violation, with the line of the contract in the message. They use no timer and no
//! runtime: run them with [`super::exec::block_on`] or on the adapter's own runtime. Each takes the FIXTURES it needs from
//! the environment (a subject prefix the bus permits, a mailbox the stub accepts, a server id the harness connected), so the
//! same suite fits a double, a stub and a live server.

use std::time::Duration;

use bytes::Bytes;
use uuid::Uuid;

use super::exec::run_alongside;
use crate::cache::{CacheStore, NonceClaim};
use crate::clock::Clock;
use crate::event_bus::EventBus;
use crate::gateway::{AgentGateway, Command, SessionId, TunnelKind};
use crate::identity::{
    AdminVerdict, IdentityAccount, IdentityAdmin, IdentityErrorKind, IdentityStep, IdentityUserId,
    NewIdentityUser, TokenGrant, TokenVerifier,
};
use crate::mailer::{Mail, MailFailureClass, MailLimits, MailStage, Mailer};
use crate::subjects::{Subject, SubjectPattern};

fn subject(text: &str) -> Subject {
    Subject::new(text).expect("the contract's subject is valid")
}

fn pattern(text: &str) -> SubjectPattern {
    SubjectPattern::new(text).expect("the contract's pattern is valid")
}

/// Time never runs backwards between two reads.
pub async fn port_contract_clock(clock: &dyn Clock) {
    let first = clock.now();
    let second = clock.now();
    assert!(second >= first, "clock: two reads must not go backwards");
}

/// The bus: ordered delivery, fan-out, `*` and `>`, request / reply, `NoResponders`, unsubscribe. `prefix` is a subject
/// prefix the bus under test may use (`contract.<run>`: no wildcard, no trailing dot).
pub async fn port_contract_event_bus(bus: &dyn EventBus, prefix: &str) {
    let p = prefix;

    // publish -> subscribe, in order, subject and payload intact, no reply subject on a plain publish
    let mut all = bus
        .subscribe(&pattern(&format!("{p}.>")))
        .await
        .expect("bus: subscribe");
    for n in 1..=3u8 {
        bus.publish(&subject(&format!("{p}.order.{n}")), Bytes::from(vec![n]))
            .await
            .expect("bus: publish");
    }
    for n in 1..=3u8 {
        let got = all
            .next()
            .await
            .expect("bus: a subscription delivers what was published");
        assert_eq!(
            got.subject.as_str(),
            format!("{p}.order.{n}"),
            "bus: messages arrive in publish order"
        );
        assert_eq!(got.payload.as_ref(), [n], "bus: the payload arrives intact");
        assert_eq!(got.reply, None, "bus: a plain publish has no reply subject");
    }

    // the broad subscription must not count as a listener for the "nobody listens" check below
    all.unsubscribe().await.expect("bus: unsubscribe");

    // `*` is exactly one token: the deeper subject is skipped, the next matching one is delivered
    let mut star = bus
        .subscribe(&pattern(&format!("{p}.w.*")))
        .await
        .expect("bus: subscribe *");
    bus.publish(&subject(&format!("{p}.w.x.y")), Bytes::from_static(b"deep"))
        .await
        .expect("bus: publish");
    bus.publish(&subject(&format!("{p}.w.x")), Bytes::from_static(b"one"))
        .await
        .expect("bus: publish");
    let got = star.next().await.expect("bus: * delivers");
    assert_eq!(
        got.payload.as_ref(),
        b"one",
        "bus: `*` matches one token, not two"
    );

    // every matching subscription gets its own copy
    let mut other = bus
        .subscribe(&pattern(&format!("{p}.fan.>")))
        .await
        .expect("bus: subscribe");
    let mut exact = bus
        .subscribe(&pattern(&format!("{p}.fan.out")))
        .await
        .expect("bus: subscribe");
    bus.publish(
        &subject(&format!("{p}.fan.out")),
        Bytes::from_static(b"copy"),
    )
    .await
    .expect("bus: publish");
    assert_eq!(
        other
            .next()
            .await
            .expect("bus: fan-out (>)")
            .payload
            .as_ref(),
        b"copy"
    );
    assert_eq!(
        exact
            .next()
            .await
            .expect("bus: fan-out (exact)")
            .payload
            .as_ref(),
        b"copy"
    );

    // request / reply: the responder answers on the reply subject it was given
    let mut responder = bus
        .subscribe(&pattern(&format!("{p}.rpc")))
        .await
        .expect("bus: subscribe");
    let rpc = subject(&format!("{p}.rpc"));
    let ask = bus.request(&rpc, Bytes::from_static(b"ping"), Duration::from_secs(5));
    let answer = async {
        let request = responder
            .next()
            .await
            .expect("bus: the responder sees the request");
        let reply = request
            .reply
            .expect("bus: a request carries a reply subject");
        let mut out = b"pong:".to_vec();
        out.extend_from_slice(&request.payload);
        bus.publish(&reply, Bytes::from(out))
            .await
            .expect("bus: the reply is published");
    };
    let reply = run_alongside(ask, answer).await;
    assert_eq!(
        reply.expect("bus: a request gets the reply").as_ref(),
        b"pong:ping",
        "bus: the reply payload reaches the requester"
    );

    // nobody listens: the request fails at once
    let nobody = bus
        .request(
            &subject(&format!("{p}.nobody")),
            Bytes::from_static(b"x"),
            Duration::from_secs(5),
        )
        .await;
    assert_eq!(
        nobody,
        Err(crate::event_bus::BusError::NoResponders),
        "bus: a request nobody listens to is NoResponders"
    );

    // unsubscribe ends the stream
    star.unsubscribe().await.expect("bus: unsubscribe");
    assert!(
        star.next().await.is_none(),
        "bus: an unsubscribed subscription yields None"
    );
}

/// The cache: the latest telemetry per server, and the atomic nonce claim.
pub async fn port_contract_cache(cache: &dyn CacheStore) {
    let ttl = Duration::from_secs(30);
    let (a, b) = (Uuid::from_u128(0xa1), Uuid::from_u128(0xb2));

    assert_eq!(
        cache.latest_telemetry(a).await.expect("cache: read"),
        None,
        "cache: a server with no sample has none"
    );
    cache
        .put_latest_telemetry(a, Bytes::from_static(b"one"), ttl)
        .await
        .expect("cache: write");
    assert_eq!(
        cache
            .latest_telemetry(a)
            .await
            .expect("cache: read")
            .as_deref(),
        Some(&b"one"[..]),
        "cache: what was put is read back"
    );
    cache
        .put_latest_telemetry(a, Bytes::from_static(b"two"), ttl)
        .await
        .expect("cache: write");
    assert_eq!(
        cache
            .latest_telemetry(a)
            .await
            .expect("cache: read")
            .as_deref(),
        Some(&b"two"[..]),
        "cache: a newer sample replaces the older"
    );
    assert_eq!(
        cache.latest_telemetry(b).await.expect("cache: read"),
        None,
        "cache: servers are independent"
    );

    let digest = [7u8; 32];
    assert_eq!(
        cache
            .claim_hello_nonce(a, &digest, ttl)
            .await
            .expect("cache: claim"),
        NonceClaim::Fresh,
        "cache: the first claim is fresh"
    );
    assert_eq!(
        cache
            .claim_hello_nonce(a, &digest, ttl)
            .await
            .expect("cache: claim"),
        NonceClaim::Replayed,
        "cache: the same claim again is a replay"
    );
    assert_eq!(
        cache
            .claim_hello_nonce(a, &[8u8; 32], ttl)
            .await
            .expect("cache: claim"),
        NonceClaim::Fresh,
        "cache: another digest is an independent claim"
    );
    assert_eq!(
        cache
            .claim_hello_nonce(b, &digest, ttl)
            .await
            .expect("cache: claim"),
        NonceClaim::Fresh,
        "cache: another server is an independent claim"
    );
}

/// The admin side of the identity provider. `email` is an address the provider does not know yet (unique per run); the
/// provider must allow the password grant for the user it creates.
pub async fn port_contract_identity_admin(admin: &dyn IdentityAdmin, email: &str) {
    let token = admin.admin_token().await.expect("identity: an admin token");
    assert!(
        !token.token.is_empty(),
        "identity: the admin token is not empty"
    );

    let user = NewIdentityUser {
        email: email.to_string(),
        password: "contract-Password-1".to_string(),
        name: "Contract User".to_string(),
    };
    let id = admin
        .create_user(&token, &user)
        .await
        .expect("identity: create a user");
    assert!(
        admin
            .user_exists(&token, &id)
            .await
            .expect("identity: lookup"),
        "identity: a created user exists"
    );
    assert_eq!(
        admin
            .user_account(&token, &id)
            .await
            .expect("identity: the account of a created user"),
        IdentityAccount::Enabled,
        "identity: a created user is enabled"
    );

    let again = admin
        .create_user(&token, &user)
        .await
        .expect_err("identity: a duplicate e-mail");
    assert_eq!(
        (again.step, again.kind),
        (IdentityStep::CreateUser, IdentityErrorKind::Conflict),
        "identity: a duplicate e-mail is a conflict at CreateUser"
    );

    admin
        .set_user_enabled(&token, &id, false)
        .await
        .expect("identity: block");
    assert_eq!(
        admin
            .user_account(&token, &id)
            .await
            .expect("identity: the account of a blocked user"),
        IdentityAccount::Disabled,
        "identity: a blocked user is disabled"
    );
    admin
        .set_user_enabled(&token, &id, true)
        .await
        .expect("identity: unblock");
    assert_eq!(
        admin
            .user_account(&token, &id)
            .await
            .expect("identity: the account of an unblocked user"),
        IdentityAccount::Enabled,
        "identity: an unblocked user is enabled again"
    );
    admin
        .set_platform_admin_role(&token, &id, true)
        .await
        .expect("identity: grant the role");
    admin
        .set_platform_admin_role(&token, &id, true)
        .await
        .expect("identity: the grant is idempotent");
    admin
        .set_platform_admin_role(&token, &id, false)
        .await
        .expect("identity: remove the role");

    let grant = |password: &str| TokenGrant::Password {
        username: email.to_string(),
        password: password.to_string(),
        scope: "openid".to_string(),
    };
    let tokens = admin
        .exchange_token(&grant("contract-Password-1"))
        .await
        .expect("identity: the password grant");
    assert!(
        !tokens.access_token.is_empty(),
        "identity: the access token is not empty"
    );
    let refused = admin
        .exchange_token(&grant("wrong"))
        .await
        .expect_err("identity: a wrong password");
    assert_eq!(
        (refused.step, refused.kind),
        (IdentityStep::TokenExchange, IdentityErrorKind::Rejected),
        "identity: a refused credential is Rejected at TokenExchange"
    );

    admin
        .delete_user(&token, &id)
        .await
        .expect("identity: delete");
    assert!(
        !admin
            .user_exists(&token, &id)
            .await
            .expect("identity: lookup"),
        "identity: a deleted user is gone"
    );
    assert_eq!(
        admin
            .user_account(&token, &id)
            .await
            .expect("identity: the account of a deleted user"),
        IdentityAccount::Missing,
        "identity: a deleted user is Missing"
    );
    admin
        .delete_user(&token, &id)
        .await
        .expect("identity: deleting a missing user is a success");
    admin
        .set_user_enabled(&token, &id, false)
        .await
        .expect("identity: blocking a missing user is a success");
    let role = admin
        .set_platform_admin_role(&token, &id, true)
        .await
        .expect_err("identity: the role of a missing user");
    assert_eq!(
        role.kind,
        IdentityErrorKind::Refused { status: 404 },
        "identity: the role mapping of a missing user is refused (404), unlike block and delete"
    );

    // An empty id would address the user LIST (`/users/`), and `.` / `..` are dot segments a URL parser resolves (`/users/..` is the
    // realm): all three are refused before anything is sent, at every step that takes an id (QA of O3: the contract pinned the
    // empty id only, the adapter also refused the dot names and the double did not).
    for bad in ["", ".", ".."] {
        let nobody = IdentityUserId(bad.to_string());
        let invalid = |step: IdentityStep, err: crate::identity::IdentityError| {
            assert_eq!(
                (err.step, err.kind),
                (step, IdentityErrorKind::InvalidInput),
                "identity: the user id {bad:?} is InvalidInput at {step:?}"
            );
        };
        invalid(
            IdentityStep::UserLookup,
            admin
                .user_exists(&token, &nobody)
                .await
                .expect_err("identity: lookup of an empty id"),
        );
        invalid(
            IdentityStep::UserLookup,
            admin
                .user_account(&token, &nobody)
                .await
                .expect_err("identity: account of an empty id"),
        );
        invalid(
            IdentityStep::SetUserEnabled,
            admin
                .set_user_enabled(&token, &nobody, false)
                .await
                .expect_err("identity: block an empty id"),
        );
        invalid(
            IdentityStep::DeleteUser,
            admin
                .delete_user(&token, &nobody)
                .await
                .expect_err("identity: delete an empty id"),
        );
        invalid(
            IdentityStep::RoleMapping,
            admin
                .set_platform_admin_role(&token, &nobody, true)
                .await
                .expect_err("identity: the role of an empty id"),
        );
    }
}

/// What a presented token says: a token that is not one of the provider's.
pub async fn port_contract_token_verifier(verifier: &dyn TokenVerifier) {
    assert_eq!(
        verifier.verify_admin_role("not-a-token").await,
        AdminVerdict::NotAdmin,
        "verifier: a token that does not even parse is NotAdmin"
    );
    let err = verifier
        .userinfo("not-a-token")
        .await
        .expect_err("verifier: userinfo of garbage");
    assert_eq!(
        (err.step, err.kind),
        (IdentityStep::Userinfo, IdentityErrorKind::Rejected),
        "verifier: a token the provider does not accept is Rejected at Userinfo"
    );
}

/// The mailer. `to` is a mailbox the implementation's relay accepts.
pub async fn port_contract_mailer(mailer: &dyn Mailer, to: &str) {
    let limits = MailLimits {
        connect_timeout: Duration::from_secs(5),
        total_timeout: Duration::from_secs(10),
    };
    let mail = Mail {
        to: to.to_string(),
        subject: "contract".to_string(),
        body: "contract body".to_string(),
    };
    assert!(
        mailer.is_configured(),
        "mailer: a mailer that sends says it is configured"
    );
    mailer
        .send(&mail, limits)
        .await
        .expect("mailer: a valid mail is sent");

    let bad = Mail {
        to: "not an address".to_string(),
        ..mail
    };
    match mailer
        .send(&bad, limits)
        .await
        .expect_err("mailer: an address that does not parse")
    {
        crate::mailer::MailError::Failed { stage, class, .. } => {
            assert_eq!(
                stage,
                MailStage::InvalidTo,
                "mailer: an address that does not parse fails at InvalidTo"
            );
            assert_eq!(
                class,
                MailFailureClass::InvalidRequest,
                "mailer: and is an invalid request (not retried)"
            );
        }
        other => panic!("mailer: an address that does not parse is a Failed, got {other:?}"),
    }
}

/// The gateway. `online` is a server whose agent the harness has connected (and answers any command); `offline` one it has not.
pub async fn port_contract_agent_gateway(gateway: &dyn AgentGateway, online: Uuid, offline: Uuid) {
    port_contract_agent_gateway_online(gateway, online, offline).await;
    port_contract_agent_gateway_tunnel_count(gateway, online).await;
}

/// The COMMAND half of [`port_contract_agent_gateway`] (VEZHA-36 O5b: an implementation that has no tunnels yet, the real
/// `LocalAgentLink` and relay before O5c, runs this one and not the other): a connected agent is online and answers a command,
/// an agent that is not connected is not online and a command to it is `Offline` or `NoResponders`.
pub async fn port_contract_agent_gateway_online(
    gateway: &dyn AgentGateway,
    online: Uuid,
    offline: Uuid,
) {
    assert!(
        gateway.is_online(online).await,
        "gateway: a connected agent is online"
    );
    assert!(
        gateway.reachable(online).await,
        "gateway: a connected agent is reachable (VEZHA-36 O6)"
    );
    assert!(
        !gateway.is_online(offline).await,
        "gateway: an agent that is not connected is not online"
    );

    let command = Command {
        kind: 1,
        params: std::collections::HashMap::new(),
    };
    gateway
        .send_command(online, command.clone())
        .await
        .expect("gateway: a command to a connected agent");
    let err = gateway
        .send_command(offline, command)
        .await
        .expect_err("gateway: a command to an absent agent");
    assert!(
        err.kind.is_not_connected(),
        "gateway: an absent agent is Offline (a hub says so) or NoResponders (nobody to ask), got {:?}",
        err.kind
    );

    // (what a fire and a tunnel to an absent agent do depends on the implementation: `port_contract_agent_gateway_absent`)
}

/// The TUNNEL half of [`port_contract_agent_gateway`]: an open tunnel to a connected agent is counted, a closed one is not.
pub async fn port_contract_agent_gateway_tunnel_count(gateway: &dyn AgentGateway, online: Uuid) {
    let before = gateway.live_session_counts(Some(online)).await;
    let tunnel = gateway
        .open_tunnel(
            online,
            SessionId("contract-session-2".to_string()),
            TunnelKind::Terminal,
            Bytes::new(),
        )
        .await
        .expect("gateway: a tunnel to a connected agent");
    let during = gateway.live_session_counts(Some(online)).await;
    assert_eq!(
        during.terminals,
        before.terminals + 1,
        "gateway: an open tunnel is counted"
    );
    tunnel.tx.close().await.expect("gateway: close the tunnel");
    let after = gateway.live_session_counts(Some(online)).await;
    assert_eq!(
        after.terminals, before.terminals,
        "gateway: a closed tunnel is not counted"
    );
}
