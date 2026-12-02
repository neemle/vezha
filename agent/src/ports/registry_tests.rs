//! The collector registry (VEZHA-208 S1): registration, which collectors a feature list switches on,
//! and what each collector is told.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use super::collector::{Collector, CollectorSpec, Platform, Platforms, Samples};
use super::doubles::ScriptedCollector;
use super::registry::{CollectorRegistry, Registered};

fn spec(id: &str, feature: Option<i32>) -> CollectorSpec {
    CollectorSpec::native(id, feature)
}

fn scripted(id: &str, feature: Option<i32>) -> Arc<ScriptedCollector> {
    Arc::new(ScriptedCollector::with_points(spec(id, feature), 1))
}

fn counts(c: &ScriptedCollector) -> (usize, usize) {
    (
        c.enables.load(Ordering::SeqCst),
        c.disables.load(Ordering::SeqCst),
    )
}

fn enabled_ids(r: &CollectorRegistry) -> Vec<String> {
    r.enabled().into_iter().map(|(s, _)| s.id).collect()
}

#[test]
fn a_collector_is_registered_off_and_a_duplicate_id_or_a_foreign_platform_is_left_out() {
    let r = CollectorRegistry::new(Platform::Macos);
    assert_eq!(r.register(scripted("a", None)), Registered::Added);
    assert!(!r.is_enabled("a"), "a collector starts switched off");
    assert_eq!(r.register(scripted("a", Some(1))), Registered::DuplicateId);

    let mut linux_only = spec("l", None);
    linux_only.platforms = Platforms::LINUX;
    assert_eq!(
        r.register(Arc::new(ScriptedCollector::with_points(linux_only, 1))),
        Registered::WrongPlatform
    );
    let mut two = spec("m", None);
    two.platforms = Platforms::LINUX.union(Platforms::MACOS);
    assert_eq!(
        r.register(Arc::new(ScriptedCollector::with_points(two, 1))),
        Registered::Added
    );
    let ids: Vec<String> = r.snapshot().into_iter().map(|(s, _)| s.id).collect();
    assert_eq!(
        ids,
        vec!["a", "m"],
        "registration order, the left-out ones absent"
    );
}

#[test]
fn platform_names_come_from_the_os_string_and_the_set_holds_what_it_was_given() {
    assert_eq!(Platform::from_os("linux"), Platform::Linux);
    assert_eq!(Platform::from_os("macos"), Platform::Macos);
    assert_eq!(Platform::from_os("windows"), Platform::Windows);
    assert_eq!(Platform::from_os("freebsd"), Platform::Other);
    let some = Platforms::LINUX.union(Platforms::WINDOWS);
    assert!(some.contains(Platform::Linux) && some.contains(Platform::Windows));
    assert!(!some.contains(Platform::Macos) && !some.contains(Platform::Other));
    assert!(Platforms::ALL.contains(Platform::Other));
    assert!(!Platforms::NONE.contains(Platform::Linux));
}

/// The rule the old `apply_active_collectors` had: a feature is on when the list holds it or the
/// list is empty; a collector with no feature is always on.
#[test]
fn a_feature_list_switches_on_the_collectors_whose_feature_it_holds() {
    let r = CollectorRegistry::new(Platform::Linux);
    let cpu = scripted("cpu", Some(10));
    let mem = scripted("mem", Some(11));
    let web = scripted("always", None);
    for c in [&cpu, &mem, &web] {
        r.register(c.clone());
    }

    r.apply_features(&[10]);
    assert_eq!(enabled_ids(&r), vec!["cpu", "always"]);
    r.apply_features(&[11, 10]);
    assert_eq!(enabled_ids(&r), vec!["cpu", "mem", "always"]);
    r.apply_features(&[999]);
    assert_eq!(
        enabled_ids(&r),
        vec!["always"],
        "a list of unknown features is not 'everything'"
    );
    r.apply_features(&[]);
    assert_eq!(enabled_ids(&r), vec!["cpu", "mem", "always"]);
}

#[test]
fn a_collector_is_told_only_when_its_state_changes() {
    let r = CollectorRegistry::new(Platform::Linux);
    let a = scripted("a", Some(1));
    let b = scripted("b", Some(2));
    r.register(a.clone());
    r.register(b.clone());

    r.apply_features(&[1]);
    assert_eq!((counts(&a), counts(&b)), ((1, 0), (0, 0)));
    // the same list again starts nothing again
    r.apply_features(&[1]);
    assert_eq!((counts(&a), counts(&b)), ((1, 0), (0, 0)));
    // the feature leaves the list: a is stopped once, b started
    r.apply_features(&[2]);
    assert_eq!((counts(&a), counts(&b)), ((1, 1), (1, 0)));
    // everything on: a starts again (a new run), b is not told again
    r.apply_features(&[]);
    assert_eq!((counts(&a), counts(&b)), ((2, 1), (1, 0)));
    // nothing: both stopped
    r.apply_features(&[3]);
    assert_eq!((counts(&a), counts(&b)), ((2, 2), (1, 1)));
}

/// The collectors are told in the order they were registered (the old manager started the
/// processes, then the containers, the services and the web collectors).
#[test]
fn collectors_are_told_in_registration_order() {
    struct Noting(String, Arc<Mutex<Vec<String>>>);
    impl Collector for Noting {
        fn describe(&self) -> CollectorSpec {
            spec(&self.0, Some(1))
        }
        fn collect(&self, _: &super::collector::CollectCtx) -> Samples {
            Samples::default()
        }
        fn on_enable(&self) {
            self.1.lock().unwrap().push(format!("on {}", self.0));
        }
        fn on_disable(&self) {
            self.1.lock().unwrap().push(format!("off {}", self.0));
        }
    }
    let log = Arc::new(Mutex::new(Vec::new()));
    let r = CollectorRegistry::new(Platform::Linux);
    for id in ["p", "c", "s"] {
        r.register(Arc::new(Noting(id.to_string(), log.clone())));
    }
    r.apply_features(&[]);
    r.disable_all();
    assert_eq!(
        *log.lock().unwrap(),
        vec!["on p", "on c", "on s", "off p", "off c", "off s"]
    );
}

#[test]
fn a_collector_can_be_switched_by_id_and_an_unknown_id_is_refused() {
    let r = CollectorRegistry::new(Platform::Linux);
    let a = scripted("a", Some(1));
    r.register(a.clone());
    assert!(!r.set_enabled("nope", true));
    assert!(r.set_enabled("a", true));
    assert!(r.is_enabled("a"));
    assert!(
        r.set_enabled("a", true),
        "already on: true, and not told again"
    );
    assert_eq!(counts(&a), (1, 0));
    assert!(r.set_enabled("a", false));
    assert!(!r.is_enabled("a"));
    assert_eq!(counts(&a), (1, 1));
}

#[test]
fn dropping_the_registry_switches_every_collector_off() {
    let r = CollectorRegistry::new(Platform::Linux);
    let a = scripted("a", Some(1));
    let b = scripted("b", Some(2));
    r.register(a.clone());
    r.register(b.clone());
    r.apply_features(&[1]);
    drop(r);
    assert_eq!(counts(&a), (1, 1), "the one that ran is stopped");
    assert_eq!(counts(&b), (0, 0), "the one that never ran is not told");
}

/// VEZHA-208 S2: a collector that only the operator's local configuration switches (`local_only`) is not
/// reached by the backend's feature list, whatever the list says, and is registered off.
#[test]
fn a_local_only_collector_is_left_alone_by_the_backends_feature_list() {
    let r = CollectorRegistry::new(Platform::Linux);
    let mut local = spec("local", None);
    local.local_only = true;
    let local = Arc::new(ScriptedCollector::with_points(local, 1));
    let native = scripted("native", None);
    r.register(local.clone());
    r.register(native.clone());
    // an empty list means "every collector": the native one starts, the local one does not
    r.apply_features(&[]);
    assert_eq!(enabled_ids(&r), vec!["native"]);
    assert_eq!(counts(&local), (0, 0), "default deny");
    // the operator's switch starts it; a feature list, empty or not, neither stops it nor tells it again
    assert!(r.set_enabled("local", true));
    for features in [vec![], vec![7], vec![1, 2, 3]] {
        r.apply_features(&features);
        assert!(r.is_enabled("local"), "{features:?}");
    }
    assert_eq!(counts(&local), (1, 0));
    // and the operator's switch stops it
    r.set_enabled("local", false);
    r.apply_features(&[]);
    assert!(!r.is_enabled("local"));
    assert_eq!(counts(&local), (1, 1));
}

#[test]
fn disable_all_is_idempotent() {
    let r = CollectorRegistry::new(Platform::Linux);
    let a = scripted("a", None);
    r.register(a.clone());
    r.apply_features(&[]);
    r.disable_all();
    r.disable_all();
    assert_eq!(counts(&a), (1, 1));
    assert!(enabled_ids(&r).is_empty());
}
