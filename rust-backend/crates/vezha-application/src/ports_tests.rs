use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use uuid::Uuid;

use crate::testing::{Doubles, ManualClock, block_on};
use crate::{
    AdminToken, AdminVerdict, BusError, CacheError, Command, GatewayErrorKind, IdentityErrorKind,
    IdentityStep, IdentityUserId, Mail, MailError, MailLimits, NewIdentityUser, NotWired, Ports,
    SessionId, Subject, SubjectPattern, TokenGrant, TunnelKind,
};

fn unwired() -> Ports {
    Ports::unwired(Arc::new(ManualClock::at_unix(0)))
}

fn subject() -> Subject {
    Subject::new("t.s").unwrap()
}

fn token() -> AdminToken {
    AdminToken {
        token: "t".to_string(),
        expires_in: None,
    }
}

#[test]
fn every_unwired_port_names_itself_and_the_operation() {
    let ports = unwired();
    block_on(async {
        let nw = |port, operation| NotWired { port, operation };

        assert_eq!(
            ports.bus.publish(&subject(), Bytes::new()).await,
            Err(BusError::NotWired(nw("event_bus", "publish")))
        );
        assert_eq!(
            ports
                .bus
                .request(&subject(), Bytes::new(), Duration::from_secs(1))
                .await,
            Err(BusError::NotWired(nw("event_bus", "request")))
        );
        let pattern = SubjectPattern::new("t.>").unwrap();
        assert_eq!(
            ports.bus.subscribe(&pattern).await.err(),
            Some(BusError::NotWired(nw("event_bus", "subscribe")))
        );

        let server = Uuid::nil();
        assert_eq!(
            ports
                .cache
                .put_latest_telemetry(server, Bytes::new(), Duration::from_secs(1))
                .await,
            Err(CacheError::NotWired(nw("cache", "put_latest_telemetry")))
        );
        assert_eq!(
            ports.cache.latest_telemetry(server).await,
            Err(CacheError::NotWired(nw("cache", "latest_telemetry")))
        );
        assert_eq!(
            ports
                .cache
                .claim_hello_nonce(server, b"d", Duration::from_secs(1))
                .await,
            Err(CacheError::NotWired(nw("cache", "claim_hello_nonce")))
        );

        let mail = Mail {
            to: "a@b.test".to_string(),
            subject: "s".to_string(),
            body: "b".to_string(),
        };
        let limits = MailLimits {
            connect_timeout: Duration::from_secs(1),
            total_timeout: Duration::from_secs(1),
        };
        assert_eq!(
            ports.mailer.send(&mail, limits).await,
            Err(MailError::NotWired(nw("mailer", "send")))
        );

        let command = Command {
            kind: 1,
            params: HashMap::new(),
        };
        let err = ports
            .agents
            .send_command(server, command)
            .await
            .unwrap_err();
        assert_eq!(
            err.kind,
            GatewayErrorKind::NotWired(nw("agent_gateway", "send_command"))
        );
        let err = ports
            .agents
            .fire_command(
                server,
                Command {
                    kind: 19,
                    params: HashMap::new(),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(
            err.kind,
            GatewayErrorKind::NotWired(nw("agent_gateway", "fire_command"))
        );
        let err = ports
            .agents
            .open_tunnel(
                server,
                SessionId("s".to_string()),
                TunnelKind::Terminal,
                Bytes::new(),
            )
            .await
            .err()
            .unwrap();
        assert_eq!(
            err.kind,
            GatewayErrorKind::NotWired(nw("agent_gateway", "open_tunnel"))
        );
    });
}

#[test]
fn every_unwired_identity_call_fails_at_its_own_step() {
    let ports = unwired();
    block_on(async {
        let admin = &ports.identity_admin;
        let user = IdentityUserId("u".to_string());
        let new_user = NewIdentityUser {
            email: "e".to_string(),
            password: "p".to_string(),
            name: "n".to_string(),
        };
        let grant = TokenGrant::RefreshToken {
            refresh_token: "r".to_string(),
        };
        let steps = [
            (
                "admin_token",
                IdentityStep::AdminToken,
                admin.admin_token().await.unwrap_err(),
            ),
            (
                "create_user",
                IdentityStep::CreateUser,
                admin.create_user(&token(), &new_user).await.unwrap_err(),
            ),
            (
                "set_user_enabled",
                IdentityStep::SetUserEnabled,
                admin
                    .set_user_enabled(&token(), &user, true)
                    .await
                    .unwrap_err(),
            ),
            (
                "delete_user",
                IdentityStep::DeleteUser,
                admin.delete_user(&token(), &user).await.unwrap_err(),
            ),
            (
                "set_platform_admin_role",
                IdentityStep::RoleLookup,
                admin
                    .set_platform_admin_role(&token(), &user, true)
                    .await
                    .unwrap_err(),
            ),
            (
                "user_exists",
                IdentityStep::UserLookup,
                admin.user_exists(&token(), &user).await.unwrap_err(),
            ),
            (
                "user_account",
                IdentityStep::UserLookup,
                admin.user_account(&token(), &user).await.unwrap_err(),
            ),
            (
                "exchange_token",
                IdentityStep::TokenExchange,
                admin.exchange_token(&grant).await.unwrap_err(),
            ),
            (
                "userinfo",
                IdentityStep::Userinfo,
                ports.token_verifier.userinfo("t").await.unwrap_err(),
            ),
        ];
        for (operation, step, error) in steps {
            assert_eq!(error.step, step, "{operation}");
            assert_eq!(
                error.kind,
                IdentityErrorKind::NotWired(NotWired {
                    port: "identity",
                    operation
                }),
                "{operation}"
            );
        }
    });
}

#[test]
fn the_unwired_answers_that_cannot_be_errors_fail_closed() {
    let ports = unwired();
    block_on(async {
        assert_eq!(
            ports.token_verifier.verify_admin_role("anything").await,
            AdminVerdict::Unknown,
            "no verifier: nobody is elevated, nothing is written"
        );
        assert!(!ports.agents.is_online(Uuid::nil()).await);
        let counts = ports.agents.live_session_counts(None).await;
        assert_eq!(
            (counts.terminals, counts.vnc, counts.docker_exec),
            (0, 0, 0)
        );
    });
}

#[test]
fn the_unwired_ports_carry_the_clock_they_were_given() {
    let clock = Arc::new(ManualClock::at_unix(1_000));
    let ports = Ports::unwired(clock.clone());
    let before = ports.clock.now();
    clock.advance_seconds(5);
    assert_eq!(
        vezha_domain::datetime::seconds_between(ports.clock.now(), before),
        5
    );
}

#[test]
fn a_slice_replaces_one_field_and_keeps_the_rest() {
    let doubles = Doubles::new();
    let ports = Ports {
        bus: doubles.bus.clone(),
        ..unwired()
    };
    block_on(async {
        ports
            .bus
            .publish(&subject(), Bytes::from_static(b"x"))
            .await
            .unwrap();
        assert!(matches!(
            ports.cache.latest_telemetry(Uuid::nil()).await,
            Err(CacheError::NotWired(_))
        ));
    });
    assert_eq!(doubles.bus.published().len(), 1);
}

#[test]
fn the_not_wired_error_says_where() {
    let e = NotWired {
        port: "cache",
        operation: "latest_telemetry",
    };
    assert_eq!(
        e.to_string(),
        "port `cache` is not wired to an adapter (operation `latest_telemetry`)"
    );
}

#[test]
fn doubles_build_ports_that_share_their_state() {
    let doubles = Doubles::new();
    let ports = doubles.ports();
    block_on(async {
        ports
            .bus
            .publish(&subject(), Bytes::from_static(b"shared"))
            .await
            .unwrap();
    });
    assert_eq!(doubles.bus.published()[0].payload.as_ref(), b"shared");
}
