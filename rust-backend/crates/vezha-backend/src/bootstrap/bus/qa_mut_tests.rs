//! VEZHA-36 O1b QA, mutation round 3: `connect_config` (the settings of the node -> the options the adapter connects with) is what
//! the process connects as: each credential form with its own pieces (plant N26: user and password swapped), the CA file (plant
//! N25a: dropped) and TLS required by the flag or by a `tls://` URL (plant N25b: dropped). A child of `bootstrap::bus`: the function
//! is private.

use std::path::PathBuf;

use super::*;

fn settings(url: &str, credentials: NatsCredentials) -> NatsSettings {
    NatsSettings {
        url: Some(url.to_string()),
        credentials,
        ..NatsSettings::default()
    }
}

#[test]
fn qa_connect_config_hands_every_credential_form_to_the_adapter_piece_for_piece() {
    let url = "nats://h:4222".to_string();
    let user_password = connect_config(
        &settings(
            &url,
            NatsCredentials::UserPassword {
                user: "the-user".into(),
                password: "the-password".into(),
            },
        ),
        url.clone(),
    );
    assert_eq!(
        user_password.credentials,
        BusCredentials::UserPassword {
            user: "the-user".into(),
            password: "the-password".into()
        }
    );
    let token = connect_config(
        &settings(&url, NatsCredentials::Token("the-token".into())),
        url.clone(),
    );
    assert_eq!(token.credentials, BusCredentials::Token("the-token".into()));
    let creds = connect_config(
        &settings(
            &url,
            NatsCredentials::CredsFile(PathBuf::from("/run/secrets/n.creds")),
        ),
        url.clone(),
    );
    assert_eq!(
        creds.credentials,
        BusCredentials::CredsFile(PathBuf::from("/run/secrets/n.creds"))
    );
    let none = connect_config(&settings(&url, NatsCredentials::None), url.clone());
    assert_eq!(none.credentials, BusCredentials::None);
    assert_eq!(none.url, url, "the caller's URL is the one connected to");
}

#[test]
fn qa_connect_config_carries_the_ca_file_and_requires_tls_by_the_flag_or_the_scheme() {
    let url = "nats://h:4222".to_string();
    // neither: no CA, TLS not required
    let plain = connect_config(&settings(&url, NatsCredentials::None), url.clone());
    assert_eq!(plain.tls_ca_file, None);
    assert!(!plain.require_tls);
    // the CA file and the flag
    let mut with = settings(&url, NatsCredentials::None);
    with.tls_ca_file = Some(PathBuf::from("/etc/ssl/nats-ca.pem"));
    with.tls_required_flag = true;
    let config = connect_config(&with, url.clone());
    assert_eq!(
        config.tls_ca_file,
        Some(PathBuf::from("/etc/ssl/nats-ca.pem"))
    );
    assert!(config.require_tls, "NATS_TLS_REQUIRED reaches the adapter");
    // a tls:// URL requires TLS with no flag
    let tls_url = "tls://h:4222".to_string();
    let by_scheme = connect_config(&settings(&tls_url, NatsCredentials::None), tls_url.clone());
    assert!(by_scheme.require_tls, "a tls:// URL requires TLS");
}
