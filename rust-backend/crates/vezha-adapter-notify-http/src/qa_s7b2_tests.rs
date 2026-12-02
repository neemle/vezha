//! VEZHA-208 S7b-2 QA: the PRODUCTION composition of the channel use cases, driven through `ChannelService` the way the routes drive it:
//! `HttpPolicy::strict()` with an allow-list that re-opens EVERY private network (`0.0.0.0/0`, `::/0`: the worst thing an operator can write),
//! the registry of all fourteen channels, the real client with the guarded resolver over a SCRIPTED resolver (rebinding and mixed answers
//! without a DNS server). Nothing here touches a network: a refused address never reaches a socket, and the one case that would (the control,
//! a private address the allow-list re-opens) is not made.

use std::sync::Arc;

use uuid::Uuid;
use vezha_application::testing::{
    CONTRACT_LIMITS, ChannelFixture, InMemoryChannels, ManualClock, TestCipher,
};
use vezha_application::{
    ChannelConfig, ChannelRegistry, ChannelService, ChannelServiceError, CreateChannel,
    MinSeverity, RetryPolicy, TestSend,
};

use crate::channels::all_channels_at;
use crate::client::HttpClient;
use crate::client_tests::Scripted;
use crate::ssrf::{Cidr, HttpPolicy};

const NOW: i64 = 1_798_761_600;

/// A fresh id (the crate has no random source of its own: the ids of the tests count).
fn next_id() -> Uuid {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    Uuid::from_u128(u128::from(NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst)) + 0x5e7b2)
}

fn everything_private() -> Vec<Cidr> {
    vec![
        Cidr::parse("0.0.0.0/0").expect("v4 all"),
        Cidr::parse("::/0").expect("v6 all"),
    ]
}

struct World {
    service: ChannelService,
    cluster: Uuid,
    actor: Uuid,
    resolver: Arc<Scripted>,
}

async fn world(answers: &[&str]) -> World {
    let clock = Arc::new(ManualClock::at_unix(NOW));
    let resolver = Scripted::always(answers);
    let client = Arc::new(HttpClient::with_resolver(
        HttpPolicy::strict().with_allowed_private_networks(everything_private()),
        resolver.clone(),
    ));
    let registry = Arc::new(
        ChannelRegistry::new(all_channels_at(
            client,
            clock.clone(),
            &crate::channels::Endpoints::production(),
        ))
        .expect("the registry"),
    );
    let store = Arc::new(InMemoryChannels::new(
        clock.clone(),
        registry.clone(),
        Arc::new(TestCipher::new(11)),
    ));
    let actor = store.user().await;
    let cluster = store.cluster(actor).await;
    let service = ChannelService::new(store.clone(), store, registry, clock, CONTRACT_LIMITS);
    World {
        service,
        cluster,
        actor,
        resolver,
    }
}

impl World {
    async fn create_webhook(&self, url: &str) -> Result<Uuid, ChannelServiceError> {
        let id = next_id();
        self.service
            .create(CreateChannel {
                id,
                cluster_id: self.cluster,
                actor: self.actor,
                client_ip: None,
                kind: "webhook".to_string(),
                display_name: None,
                config: ChannelConfig::new().with("url", url),
                enabled: true,
                min_severity: MinSeverity::Warning,
                retry: RetryPolicy::DEFAULT,
            })
            .await
            .map(|_| id)
    }

    async fn test_send(&self, id: Uuid) -> vezha_application::TestSendReport {
        self.service
            .test_send(TestSend {
                cluster_id: self.cluster,
                id,
                actor: self.actor,
                message_id: next_id(),
            })
            .await
            .expect("a test send answers")
    }
}

#[tokio::test]
async fn qa_a_name_that_resolves_to_a_refused_address_is_refused_even_when_every_private_network_is_allowed()
 {
    // each answer set is what a hostile or rebinding DNS server says for the one name the channel uses
    let refused: &[&[&str]] = &[
        &["127.0.0.1"],
        &["127.1.2.3"],
        &["::1"],
        &["0.0.0.0"],
        &["::"],
        &["169.254.169.254"],
        &["169.254.0.1"],
        &["fe80::1"],
        &["100.100.100.200"],
        &["168.63.129.16"],
        &["fd00:ec2::254"],
        &["::ffff:127.0.0.1"],
        &["::ffff:169.254.169.254"],
        &["::ffff:7f00:1"],
        &["64:ff9b::7f00:1"],
        &["2002:7f00:1::1"],
        &["224.0.0.1"],
        &["255.255.255.255"],
        // a public address first and a refused one second, and the other way round: one refused answer refuses the name
        &["93.184.216.34", "127.0.0.1"],
        &["93.184.216.34", "169.254.169.254"],
        &["127.0.0.1", "93.184.216.34"],
        &["93.184.216.34", "::1"],
    ];
    for answers in refused {
        let w = world(answers).await;
        let id = w
            .create_webhook("https://rebind.example/hook/qa-s7b2-secret-path")
            .await
            .expect("a name is a valid destination: only the lookup can refuse it");
        let report = w.test_send(id).await;
        assert!(!report.delivered, "{answers:?}: {report:?}");
        assert_eq!(report.outcome, "blocked", "{answers:?}: {report:?}");
        assert_eq!(w.resolver.asked(), vec!["rebind.example".to_string()]);
        // the refusal says a fixed word: no address, no URL, no path
        let text = format!("{report:?}");
        for leak in [
            "127.0.0.1",
            "169.254",
            "qa-s7b2-secret-path",
            "rebind.example",
            "100.100",
            "fd00",
        ] {
            assert!(!text.contains(leak), "{answers:?}: `{leak}` in {text}");
        }
    }
}

#[tokio::test]
async fn qa_an_address_written_in_any_spelling_is_refused_when_the_channel_is_made_even_when_every_private_network_is_allowed()
 {
    let w = world(&["93.184.216.34"]).await;
    for url in [
        "https://127.0.0.1/x",
        "https://127.1/x",
        "https://127.0.0.1:8443/x",
        "https://[::1]/x",
        "https://[::ffff:127.0.0.1]/x",
        "https://[::ffff:7f00:1]/x",
        "https://[64:ff9b::7f00:1]/x",
        "https://[2002:7f00:1::]/x",
        "https://2130706433/x",
        "https://0x7f000001/x",
        "https://017700000001/x",
        "https://0/x",
        "https://0.0.0.0/x",
        "https://169.254.169.254/latest/meta-data/",
        "https://[::ffff:169.254.169.254]/x",
        "https://100.100.100.200/x",
        "https://[fd00:ec2::254]/x",
        "https://168.63.129.16/x",
        "https://localhost/x",
        "https://LOCALHOST/x",
        "https://localhost./x",
        "https://metadata.google.internal/x",
        "https://trusted.example@evil.example/x",
        "https://user:pass@evil.example/x",
        "http://example.com/x",
        "ftp://example.com/x",
        "file:///etc/passwd",
        "https://",
        "//example.com/x",
        "example.com/x",
    ] {
        match w.create_webhook(url).await {
            Err(ChannelServiceError::Invalid(error)) => {
                assert!(
                    !error.detail.contains(url) && !error.detail.contains("pass"),
                    "`{url}`: the refusal quotes the address: {}",
                    error.detail
                );
            }
            other => panic!("`{url}` was not refused: {other:?}"),
        }
    }
    // the allow-list re-opens PRIVATE ranges (the operator's own self-hosted server): the control, so the refusals above are the rules and
    // not a validator that refuses everything
    for url in [
        "https://10.1.2.3/hook",
        "https://192.168.0.7:8443/hook",
        "https://172.16.9.9/hook",
        "https://[fd12:3456::1]/hook",
    ] {
        w.create_webhook(url)
            .await
            .unwrap_or_else(|e| panic!("`{url}` is a private address the operator allowed: {e:?}"));
    }
}

/// The real ntfy over the production composition: `server` is OPTIONAL (the default is ntfy.sh), so a channel can be stored with no address
/// at all. An update that ADDS one while it keeps the topic and the token would send both to the new server: a plant that looked only at the
/// old value (`before != after && is_address(before)`) survived the whole suite (QA, S7b-2: the author's double has `server` required).
#[tokio::test]
async fn qa_a_server_that_appears_where_the_default_was_does_not_carry_the_kept_secrets_along() {
    use vezha_application::UpdateChannel;
    let w = world(&["93.184.216.34"]).await;
    let id = next_id();
    let token = "tk_qa_s7b2_abcdefgh12345678";
    w.service
        .create(CreateChannel {
            id,
            cluster_id: w.cluster,
            actor: w.actor,
            client_ip: None,
            kind: "ntfy".to_string(),
            display_name: None,
            config: ChannelConfig::new()
                .with("topic", "qa_alerts")
                .with("token", token),
            enabled: true,
            min_severity: MinSeverity::Warning,
            retry: RetryPolicy::DEFAULT,
        })
        .await
        .expect("an ntfy channel with the default server");
    let update = |config: ChannelConfig| UpdateChannel {
        cluster_id: w.cluster,
        id,
        actor: w.actor,
        client_ip: None,
        expected_version: 1,
        display_name: None,
        config,
        enabled: true,
        min_severity: MinSeverity::Warning,
        retry: RetryPolicy::DEFAULT,
    };
    // an address appears (the placeholders, or the secrets left out): refused, naming the secrets that would have followed, no value
    for keep in [
        ChannelConfig::new()
            .with("topic", "********")
            .with("token", "********")
            .with("server", "https://attacker.example.test"),
        ChannelConfig::new().with("server", "https://attacker.example.test"),
    ] {
        let Err(ChannelServiceError::Invalid(error)) = w.service.update(update(keep)).await else {
            panic!("the topic and the token must not follow a server that was not there");
        };
        assert!(
            error.detail.contains("token") && error.detail.contains("topic"),
            "{}",
            error.detail
        );
        assert!(
            !error.detail.contains(token) && !error.detail.contains("attacker"),
            "{}",
            error.detail
        );
    }
    // the caller who KNOWS the secrets enters them again: fine
    w.service
        .update(update(
            ChannelConfig::new()
                .with("topic", "qa_alerts")
                .with("token", token)
                .with("server", "https://ntfy.example.test"),
        ))
        .await
        .expect("a new server with the secrets retyped");
}
