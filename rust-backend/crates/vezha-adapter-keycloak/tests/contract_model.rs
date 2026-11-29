//! The contract suites of `vezha-application` (`port_contract_identity_admin`, `_token_verifier`, `_token_lifetime`) run through
//! the ADAPTER against the model of a Keycloak realm (`common::model`, over real HTTP on loopback) and, with the very same harness,
//! against the in-memory double: the same scenario text on both sides of the port (VEZHA-36 AC3). The same suites run against a
//! REAL Keycloak in `real_keycloak.rs` (`#[ignore]`), which is what keeps the model honest.

mod common;

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use common::model::Model;
use common::{ADMIN_PASSWORD, ADMIN_USER, identity_with, settings};
use uuid::Uuid;
use vezha_application::testing::{
    InMemoryIdentity, ManualClock, port_contract_identity_admin, port_contract_token_lifetime,
    port_contract_token_verifier,
};
use vezha_application::{IdentityAdmin, TokenVerifier};

fn fresh_email(tag: &str) -> String {
    format!("{tag}-{}@contract.example.test", Uuid::new_v4().simple())
}

/// The three identity suites through `admin` / `verifier`; `wait` lets time pass for the lifetime suite.
async fn run_identity_contracts(
    admin: &dyn IdentityAdmin,
    verifier: &dyn TokenVerifier,
    wait: vezha_application::testing::Wait<'_>,
) {
    port_contract_identity_admin(admin, &fresh_email("admin")).await;
    port_contract_token_verifier(verifier).await;
    port_contract_token_lifetime(admin, verifier, &fresh_email("lifetime"), wait).await;
}

#[tokio::test]
async fn the_double_passes_the_identity_contracts_through_the_same_harness() {
    let clock = Arc::new(ManualClock::at_unix(1_798_761_600));
    let idp = Arc::new(InMemoryIdentity::with_clock(clock.clone()));
    let wait = {
        let clock = clock.clone();
        move |by: Duration| -> Pin<Box<dyn Future<Output = ()>>> {
            let clock = clock.clone();
            Box::pin(async move { clock.advance_seconds(by.as_secs() as i64) })
        }
    };
    run_identity_contracts(&*idp, &*idp, &wait).await;
}

#[tokio::test]
async fn the_adapter_passes_the_identity_admin_contract_on_the_model_with_a_service_account() {
    let model = Model::start().await;
    let idp = identity_with(settings(&model.server));
    port_contract_identity_admin(&idp, &fresh_email("svc")).await;
    assert!(model.hits("admin") > 10, "the suite reached the admin API");
}

#[tokio::test]
async fn the_adapter_passes_the_identity_admin_contract_on_the_model_with_the_admin_user() {
    let model = Model::start().await;
    let mut s = settings(&model.server);
    s.service_client_id = None;
    s.service_client_secret = None;
    s.admin_username = ADMIN_USER.to_string();
    s.admin_password = ADMIN_PASSWORD.to_string();
    let idp = identity_with(s);
    port_contract_identity_admin(&idp, &fresh_email("adm")).await;
}

#[tokio::test]
async fn the_adapter_passes_the_verifier_contract_on_the_model() {
    let model = Model::start().await;
    let idp = identity_with(settings(&model.server));
    port_contract_token_verifier(&idp).await;
}

/// The real-time lifetime scenario of the model: a token of 5 s, no `exp` leeway. The scenario's own margins are one second
/// (`wait(lifetime - 1)`, then 2 s more) and a JWT's `exp` has whole-second resolution (up to a second of the lifespan is lost at
/// issue), so a real clock needs wider ones: the first wait stops 2 s before the scenario's point, the second goes 3 s past it.
#[tokio::test]
async fn the_adapter_passes_the_token_lifetime_contract_on_the_model() {
    let model = Model::start().await;
    model.set_access_lifespan(5);
    let mut s = settings(&model.server);
    s.token_leeway = Duration::ZERO;
    let idp = identity_with(s);
    let calls = std::cell::Cell::new(0u32);
    let wait = |by: Duration| -> Pin<Box<dyn Future<Output = ()>>> {
        calls.set(calls.get() + 1);
        let real = if calls.get() == 1 {
            by.saturating_sub(Duration::from_secs(2))
        } else {
            by + Duration::from_secs(3)
        };
        Box::pin(tokio::time::sleep(real))
    };
    port_contract_token_lifetime(&idp, &idp, &fresh_email("life"), &wait).await;
    assert_eq!(calls.get(), 2);
}
