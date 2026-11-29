use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use crate::testing::{
    InMemoryIdentity, ManualClock, block_on, port_contract_identity_admin,
    port_contract_token_lifetime, port_contract_token_verifier,
};
use crate::{
    AdminToken, AdminVerdict, IdentityAccount, IdentityAdmin, IdentityError, IdentityErrorKind,
    IdentityStep, IdentityUserId, NewIdentityUser, TokenGrant, TokenVerifier,
};

fn new_user(email: &str) -> NewIdentityUser {
    NewIdentityUser {
        email: email.to_string(),
        password: "pw-1".to_string(),
        name: "N N".to_string(),
    }
}

fn password(email: &str, password: &str) -> TokenGrant {
    TokenGrant::Password {
        username: email.to_string(),
        password: password.to_string(),
        scope: "openid".to_string(),
    }
}

#[test]
fn the_double_passes_the_identity_contracts() {
    let idp = InMemoryIdentity::new();
    block_on(async {
        port_contract_identity_admin(&idp, "contract@example.test").await;
        port_contract_token_verifier(&idp).await;
    });
}

#[test]
fn an_admin_call_with_a_token_the_provider_never_issued_is_refused() {
    let idp = InMemoryIdentity::new();
    let forged = AdminToken {
        token: "forged".to_string(),
        expires_in: None,
    };
    let err = block_on(idp.create_user(&forged, &new_user("a@example.test"))).unwrap_err();
    assert_eq!(
        err,
        IdentityError::new(
            IdentityStep::CreateUser,
            IdentityErrorKind::Refused { status: 401 }
        )
    );
    assert_eq!(idp.user_count(), 0);
}

#[test]
fn an_e_mail_conflicts_whatever_its_case() {
    let idp = InMemoryIdentity::new();
    block_on(async {
        let token = idp.admin_token().await.unwrap();
        idp.create_user(&token, &new_user("Mixed@Example.test"))
            .await
            .unwrap();
        let err = idp
            .create_user(&token, &new_user("mixed@example.TEST"))
            .await
            .unwrap_err();
        assert_eq!(err.kind, IdentityErrorKind::Conflict);
    });
}

#[test]
fn block_unblock_and_the_role_change_what_the_provider_holds() {
    let idp = InMemoryIdentity::new();
    block_on(async {
        let token = idp.admin_token().await.unwrap();
        let id = idp
            .create_user(&token, &new_user("a@example.test"))
            .await
            .unwrap();
        assert_eq!(
            idp.user(&id),
            Some(("a@example.test".to_string(), true, false))
        );
        idp.set_user_enabled(&token, &id, false).await.unwrap();
        idp.set_platform_admin_role(&token, &id, true)
            .await
            .unwrap();
        assert_eq!(
            idp.user(&id),
            Some(("a@example.test".to_string(), false, true))
        );
    });
}

#[test]
fn a_blocked_user_cannot_get_tokens_and_a_deleted_user_loses_the_ones_issued() {
    let idp = InMemoryIdentity::new();
    block_on(async {
        let token = idp.admin_token().await.unwrap();
        let id = idp
            .create_user(&token, &new_user("a@example.test"))
            .await
            .unwrap();
        let tokens = idp
            .exchange_token(&password("a@example.test", "pw-1"))
            .await
            .unwrap();
        assert!(idp.userinfo(&tokens.access_token).await.is_ok());

        idp.set_user_enabled(&token, &id, false).await.unwrap();
        assert_eq!(
            idp.exchange_token(&password("a@example.test", "pw-1"))
                .await
                .unwrap_err()
                .kind,
            IdentityErrorKind::Rejected
        );
        assert_eq!(
            idp.userinfo(&tokens.access_token).await.unwrap_err().kind,
            IdentityErrorKind::Rejected,
            "a blocked user's access token is no longer accepted"
        );

        idp.set_user_enabled(&token, &id, true).await.unwrap();
        idp.delete_user(&token, &id).await.unwrap();
        assert!(idp.userinfo(&tokens.access_token).await.is_err());
        assert!(
            idp.exchange_token(&TokenGrant::RefreshToken {
                refresh_token: tokens.refresh_token
            })
            .await
            .is_err()
        );
    });
}

#[test]
fn a_refresh_token_and_a_code_are_single_use() {
    let idp = InMemoryIdentity::new();
    let id = idp.seed_user("a@example.test", "pw-1", "A", false);
    idp.issue_code("code-1", &id);
    block_on(async {
        let code = TokenGrant::AuthorizationCode {
            code: "code-1".to_string(),
            code_verifier: "v".to_string(),
            redirect_uri: "https://app.example.test/cb".to_string(),
        };
        let first = idp.exchange_token(&code).await.unwrap();
        assert_eq!(
            idp.exchange_token(&code).await.unwrap_err().kind,
            IdentityErrorKind::Rejected
        );

        let refresh = |token: &str| TokenGrant::RefreshToken {
            refresh_token: token.to_string(),
        };
        let second = idp
            .exchange_token(&refresh(&first.refresh_token))
            .await
            .unwrap();
        assert_ne!(second.access_token, first.access_token);
        assert_eq!(
            idp.exchange_token(&refresh(&first.refresh_token))
                .await
                .unwrap_err()
                .kind,
            IdentityErrorKind::Rejected,
            "the used refresh token is spent"
        );
        assert!(
            idp.exchange_token(&refresh(&second.refresh_token))
                .await
                .is_ok()
        );
    });
}

#[test]
fn the_userinfo_profile_carries_the_stored_identity() {
    let idp = InMemoryIdentity::new();
    let id = idp.seed_user("a@example.test", "pw-1", "Ann Lee", false);
    let access = idp.issue_access_token(&id);
    let profile = block_on(idp.userinfo(&access)).unwrap();
    assert_eq!(profile.sub, id.0);
    assert_eq!(profile.email, "a@example.test");
    assert_eq!(profile.name, "Ann Lee");
    assert!(profile.email_verified);
}

#[test]
fn the_admin_verdict_follows_the_role_and_can_be_overridden() {
    let idp = InMemoryIdentity::new();
    let admin = idp.seed_user("admin@example.test", "pw", "Admin", true);
    let plain = idp.seed_user("user@example.test", "pw", "User", false);
    let (admin_token, plain_token) = (
        idp.issue_access_token(&admin),
        idp.issue_access_token(&plain),
    );
    block_on(async {
        assert_eq!(
            idp.verify_admin_role(&admin_token).await,
            AdminVerdict::Admin
        );
        assert_eq!(
            idp.verify_admin_role(&plain_token).await,
            AdminVerdict::NotAdmin
        );
        assert_eq!(
            idp.verify_admin_role("unknown").await,
            AdminVerdict::NotAdmin
        );

        // a key set that cannot be fetched: nobody can be decided
        idp.set_verdict_override(Some(AdminVerdict::Unknown));
        assert_eq!(
            idp.verify_admin_role(&admin_token).await,
            AdminVerdict::Unknown
        );
        idp.set_verdict_override(None);
        assert_eq!(
            idp.verify_admin_role(&admin_token).await,
            AdminVerdict::Admin
        );
    });
}

#[test]
fn a_scripted_failure_hits_the_next_call_of_that_step_only() {
    let idp = InMemoryIdentity::new();
    idp.fail_next(IdentityStep::UserLookup, IdentityErrorKind::Unavailable);
    block_on(async {
        let token = idp.admin_token().await.unwrap();
        let id = IdentityUserId("u".to_string());
        assert_eq!(
            idp.user_exists(&token, &id).await.unwrap_err(),
            IdentityError::new(IdentityStep::UserLookup, IdentityErrorKind::Unavailable)
        );
        assert_eq!(idp.user_exists(&token, &id).await, Ok(false), "one shot");
    });
}

#[test]
fn the_verdict_helpers_say_who_elevates_and_who_decides() {
    assert!(AdminVerdict::Admin.is_admin());
    for v in [
        AdminVerdict::NotAdmin,
        AdminVerdict::Unknown,
        AdminVerdict::NoClaim,
    ] {
        assert!(!v.is_admin(), "{v:?}");
    }
    assert_eq!(AdminVerdict::Admin.decided(), Some(true));
    assert_eq!(AdminVerdict::NotAdmin.decided(), Some(false));
    assert_eq!(AdminVerdict::Unknown.decided(), None);
    assert_eq!(AdminVerdict::NoClaim.decided(), None);
}

#[test]
fn secrets_stay_out_of_debug_output() {
    let token = AdminToken {
        token: "s3cret-admin".to_string(),
        expires_in: Some(60),
    };
    let user = NewIdentityUser {
        email: "a@example.test".to_string(),
        password: "s3cret-password".to_string(),
        name: "A".to_string(),
    };
    let grant = TokenGrant::Password {
        username: "a@example.test".to_string(),
        password: "s3cret-password".to_string(),
        scope: "openid".to_string(),
    };
    let set = crate::TokenSet {
        access_token: "s3cret-access".to_string(),
        refresh_token: "s3cret-refresh".to_string(),
        expires_in: 300,
    };
    for shown in [
        format!("{token:?}"),
        format!("{user:?}"),
        format!("{grant:?}"),
        format!("{set:?}"),
    ] {
        assert!(!shown.contains("s3cret"), "{shown}");
    }
}

/// A `wait` for the contract suites: moves the clock by hand.
fn clock_wait(
    clock: &Arc<ManualClock>,
) -> impl Fn(Duration) -> Pin<Box<dyn Future<Output = ()>>> + use<> {
    let clock = clock.clone();
    move |d: Duration| {
        clock.advance_seconds(i64::try_from(d.as_secs()).unwrap());
        Box::pin(async {})
    }
}

#[test]
fn the_double_passes_the_token_lifetime_contract_on_its_clock() {
    let clock = Arc::new(ManualClock::at_unix(1_800_000_000));
    let idp = InMemoryIdentity::with_clock(clock.clone());
    let wait = clock_wait(&clock);
    block_on(port_contract_token_lifetime(
        &idp,
        &idp,
        "lifetime@example.test",
        &wait,
    ));
}

#[test]
fn an_access_token_lives_for_its_expires_in_to_the_second_and_a_refresh_gives_a_new_lifetime() {
    let clock = Arc::new(ManualClock::at_unix(1_800_000_000));
    let idp = InMemoryIdentity::with_clock(clock.clone());
    let id = idp.seed_user("u@example.test", "pw-1", "U", true);
    block_on(async {
        let first = idp
            .exchange_token(&password("u@example.test", "pw-1"))
            .await
            .unwrap();
        assert_eq!(first.expires_in, 300);
        clock.advance_seconds(299);
        assert!(
            idp.userinfo(&first.access_token).await.is_ok(),
            "one second left"
        );
        assert_eq!(
            idp.verify_admin_role(&first.access_token).await,
            AdminVerdict::Admin
        );
        // a refresh at that moment starts a new lifetime; the old access token still ends on its own deadline
        let second = idp
            .exchange_token(&TokenGrant::RefreshToken {
                refresh_token: first.refresh_token.clone(),
            })
            .await
            .unwrap();
        clock.advance_seconds(1);
        let err = idp.userinfo(&first.access_token).await.unwrap_err();
        assert_eq!(
            (err.step, err.kind),
            (IdentityStep::Userinfo, IdentityErrorKind::Rejected),
            "at the deadline itself"
        );
        assert_eq!(
            idp.verify_admin_role(&first.access_token).await,
            AdminVerdict::NotAdmin
        );
        assert!(
            idp.userinfo(&second.access_token).await.is_ok(),
            "the new token has its own 300 s"
        );
        clock.advance_seconds(299);
        assert!(idp.userinfo(&second.access_token).await.is_err());
        // a shortcut token follows the same clock
        let shortcut = idp.issue_access_token(&id);
        assert!(idp.userinfo(&shortcut).await.is_ok());
        clock.advance_seconds(300);
        assert!(idp.userinfo(&shortcut).await.is_err());
    });
}

#[test]
fn the_account_of_a_user_is_what_the_provider_holds() {
    let idp = InMemoryIdentity::new();
    block_on(async {
        let token = idp.admin_token().await.unwrap();
        let id = idp.seed_user("acc@example.test", "pw-1", "A A", false);
        assert_eq!(
            idp.user_account(&token, &id).await.unwrap(),
            IdentityAccount::Enabled
        );
        idp.set_user_enabled(&token, &id, false).await.unwrap();
        assert_eq!(
            idp.user_account(&token, &id).await.unwrap(),
            IdentityAccount::Disabled
        );
        idp.delete_user(&token, &id).await.unwrap();
        assert_eq!(
            idp.user_account(&token, &id).await.unwrap(),
            IdentityAccount::Missing
        );
        let forged = AdminToken {
            token: "forged".to_string(),
            expires_in: None,
        };
        let err = idp.user_account(&forged, &id).await.unwrap_err();
        assert_eq!(
            (err.step, err.kind),
            (
                IdentityStep::UserLookup,
                IdentityErrorKind::Refused { status: 401 }
            ),
            "a token the provider never issued is a 401 here too (the watchdog reads it as refused)"
        );
    });
}

#[test]
fn an_empty_user_id_is_refused_before_anything_is_asked() {
    let idp = InMemoryIdentity::new();
    block_on(async {
        let nobody = IdentityUserId(String::new());
        // not even a token check: `forged` would be a 401 if the id were looked at second
        let forged = AdminToken {
            token: "forged".to_string(),
            expires_in: None,
        };
        let err = idp.user_exists(&forged, &nobody).await.unwrap_err();
        assert_eq!(err.kind, IdentityErrorKind::InvalidInput);
        let err = idp
            .set_platform_admin_role(&forged, &nobody, true)
            .await
            .unwrap_err();
        assert_eq!(
            (err.step, err.kind),
            (IdentityStep::RoleMapping, IdentityErrorKind::InvalidInput)
        );
    });
}
