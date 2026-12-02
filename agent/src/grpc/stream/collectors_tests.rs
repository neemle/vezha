//! What the message loop does with the collectors of its stream (VEZHA-208 S1; two plants of the QA
//! round on the new code survived every test: the loop applied an empty feature list on every
//! `ConfigUpdate`, and nothing switched the collectors off when the loop ended): a `ConfigUpdate`
//! gives the registry the feature list it carries, and the end of the loop, however it ends, switches
//! every collector off.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use super::super::proto::{server_to_agent, ConfigUpdate, MetricConfig, ServerToAgent};
use super::serve_messages;
use super::test_support::session_with_collectors;
use crate::ports::collector::{CollectorSpec, Platform};
use crate::ports::doubles::{ScriptedCollector, SpyExecutor};
use crate::ports::registry::CollectorRegistry;

type Item = Result<ServerToAgent, tonic::Status>;

const CPU: i32 = 10;
const MEMORY: i32 = 11;

fn config_update(features: &[i32]) -> Item {
    Ok(ServerToAgent {
        payload: Some(server_to_agent::Payload::ConfigUpdate(ConfigUpdate {
            metric_config: Some(MetricConfig {
                active_collectors: features.to_vec(),
                ..Default::default()
            }),
        })),
    })
}

fn new_registry() -> (
    Arc<CollectorRegistry>,
    Arc<ScriptedCollector>,
    Arc<ScriptedCollector>,
) {
    let registry = Arc::new(CollectorRegistry::new(Platform::current()));
    let cpu = Arc::new(ScriptedCollector::with_points(
        CollectorSpec::native("cpu", Some(CPU)),
        1,
    ));
    let memory = Arc::new(ScriptedCollector::with_points(
        CollectorSpec::native("memory", Some(MEMORY)),
        1,
    ));
    registry.register(cpu.clone());
    registry.register(memory.clone());
    (registry, cpu, memory)
}

fn counts(c: &ScriptedCollector) -> (usize, usize) {
    (
        c.enables.load(Ordering::SeqCst),
        c.disables.load(Ordering::SeqCst),
    )
}

async fn serve(registry: Arc<CollectorRegistry>, items: Vec<Item>) -> Result<(), String> {
    let (tx, _rx) = tokio::sync::mpsc::channel(16);
    let (session, _) = session_with_collectors(tx, Arc::new(SpyExecutor::unhandled()), registry);
    let mut stream = tokio_stream::iter(items);
    serve_messages(&mut stream, session)
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// The list of the update is the list the registry gets: only the collectors of its features run, an
/// empty list is everything. (The loop ends at the end of the list, which switches everything off,
/// so the counts are read from the hooks, and the next test reads the end.)
#[tokio::test]
async fn a_config_update_gives_the_registry_the_feature_list_it_carries() {
    let (registry, cpu, memory) = new_registry();
    serve(registry.clone(), vec![config_update(&[CPU])])
        .await
        .unwrap();
    assert_eq!(counts(&cpu), (1, 1), "on for its feature, off at the end");
    assert_eq!(counts(&memory), (0, 0), "its feature was not in the list");

    let (registry, cpu, memory) = new_registry();
    serve(registry, vec![config_update(&[MEMORY, CPU])])
        .await
        .unwrap();
    assert_eq!((counts(&cpu), counts(&memory)), ((1, 1), (1, 1)));

    // the list changes between two updates: one is stopped, the other started
    let (registry, cpu, memory) = new_registry();
    serve(
        registry,
        vec![config_update(&[CPU]), config_update(&[MEMORY])],
    )
    .await
    .unwrap();
    assert_eq!((counts(&cpu), counts(&memory)), ((1, 1), (1, 1)));

    // an empty list is everything
    let (registry, cpu, memory) = new_registry();
    serve(registry, vec![config_update(&[])]).await.unwrap();
    assert_eq!((counts(&cpu), counts(&memory)), ((1, 1), (1, 1)));
}

/// However the loop ends, the collectors it switched on are switched off: the end of the stream, a
/// transport error. (A collector's worker threads end with it: what dropping the old manager did.)
#[tokio::test]
async fn the_collectors_are_switched_off_when_the_loop_ends_however_it_ends() {
    let (registry, cpu, memory) = new_registry();
    registry.apply_features(&[]);
    assert_eq!((counts(&cpu), counts(&memory)), ((1, 0), (1, 0)));
    serve(registry.clone(), vec![]).await.unwrap();
    assert_eq!((counts(&cpu), counts(&memory)), ((1, 1), (1, 1)));

    let (registry, cpu, memory) = new_registry();
    registry.apply_features(&[]);
    let end = serve(
        registry.clone(),
        vec![Err(tonic::Status::unavailable("connection reset"))],
    )
    .await;
    assert!(end.is_err());
    assert_eq!((counts(&cpu), counts(&memory)), ((1, 1), (1, 1)));
}
