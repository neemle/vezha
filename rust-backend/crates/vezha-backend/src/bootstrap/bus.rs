// VEZHA-36 O1b: the composition of the event bus port.
//
// ONE function turns the NATS settings into the process's bus: a `NatsEventBus` over the process-wide sealer (`AuthSealer::process_wide()`,
// in EVERY mode that holds NATS, keyed or not: the unkeyed-node rule of `nats_auth` lives in the sealer and `NatsEventBus::new`, which has
// none, is never used in production: F1 of `## VEZHA-36 O1a QA and TL review`), or a `DisabledBus` when there is no NATS to talk to.
//
// | mode | holds a bus | built by | where it lives |
// |---|---|---|---|
// | `business-api` | yes | `assemble_app_state_with` calls [`compose_bus`] ONCE and hands it to `BusinessAdapters::bus` | `AppState::ports.bus`; the handlers read `AppState::nats()` |
// | the ingress embedded in `business-api` | the SAME one | `start_embedded_grpc` passes `state.nats()` to `grpc_runtime_from_parts` | `GrpcRuntimeState::nats` |
// | `ingress`, `enrollment` | yes | `build_grpc_runtime_state` calls [`compose_bus`] (settings from the environment) | `GrpcRuntimeState::nats` |
// | `alert-evaluator`, `notifications` | yes | `spawn_aux_workers` calls [`worker_bus`] | the argument of `alert_eval::run` / `notify::run` |
// | `live-view`, `audit-export`, `db-migrator` | none | (no NATS use) | |
//
// The two modes with no `AppState` (and so no `Ports`) keep the bus in the runtime state they already have (the O2b decision for the
// cache): `ports_for_mode` was not introduced, the modes that hold a bus do not share a state type, and a second `Ports` for a process
// without a handler would be a struct nobody reads. The census of the modes is `bus_census_tests`.
//
// What "no NATS" means, as before O1b: `NATS_URL` unset, or credentials / TLS material the client cannot use, or an address it cannot
// parse: the bus is disabled (`is_configured()` false), every holder keeps its `None` behaviour. A server that is down, unreachable or
// mute at start is NOT "no NATS": the bus connects in the background (the start-up waits for the first outcome, 2.5 s at most) and
// recovers without a restart; before O1b the process waited 18 to 38 s and then ran without NATS for the rest of its life.

use std::sync::Arc;

use vezha_adapter_nats::{
    ConnectPolicy, DisabledBus, NatsConnect, NatsCredentials as BusCredentials, NatsEventBus,
};

use crate::nats_auth::adapter_sealer::AuthSealer;
use crate::nats_auth::{NatsCredentials, NatsSettings};
use crate::*;

/// The bus of a process, and the concrete adapter behind it when there is one (its counters go to `/metrics`).
pub(crate) struct ComposedBus {
    pub(crate) bus: SharedBus,
    pub(crate) nats: Option<Arc<NatsEventBus>>,
}

impl ComposedBus {
    /// The counters of the adapter as the closure `/metrics` reads at each scrape (`None` for the disabled bus: no NATS series).
    pub(crate) fn totals_source(&self) -> Option<crate::metrics::NatsTotalsSource> {
        self.nats.clone().map(|bus| {
            let source: crate::metrics::NatsTotalsSource = Arc::new(move || {
                let counters = bus.counters();
                crate::metrics::NatsTotals {
                    skipped_malformed: counters.skipped_malformed,
                    dropped_unopened: counters.dropped_unopened,
                    slow_consumers: counters.slow_consumers,
                    publish_dropped_down: counters.dropped_down,
                }
            });
            source
        })
    }

    fn disabled() -> Self {
        Self {
            bus: Arc::new(DisabledBus),
            nats: None,
        }
    }
}

/// What the settings ask the adapter for (the URL is the caller's: `AppConfig::nats_url` overrides `nats.url`).
fn connect_config(settings: &NatsSettings, url: String) -> NatsConnect {
    NatsConnect {
        url,
        credentials: match &settings.credentials {
            NatsCredentials::None => BusCredentials::None,
            NatsCredentials::UserPassword { user, password } => BusCredentials::UserPassword {
                user: user.clone(),
                password: password.clone(),
            },
            NatsCredentials::Token(token) => BusCredentials::Token(token.clone()),
            NatsCredentials::CredsFile(path) => BusCredentials::CredsFile(path.clone()),
        },
        tls_ca_file: settings.tls_ca_file.clone(),
        require_tls: settings.tls_required(),
    }
}

/// The bus of a process for `settings` (the process-wide authentication must be installed already: `load_nats_settings` /
/// `AppConfig::from_lookup` do it, and the sealer reads it at every call). Never waits for NATS beyond the adapter's start-up bound.
pub(crate) async fn compose_bus(settings: &NatsSettings) -> ComposedBus {
    compose_bus_with(settings, ConnectPolicy::default()).await
}

/// [`compose_bus`] with the bounds given (the tests use short ones).
pub(crate) async fn compose_bus_with(
    settings: &NatsSettings,
    policy: ConnectPolicy,
) -> ComposedBus {
    let Some(url) = settings.url.clone() else {
        return ComposedBus::disabled();
    };
    // the URL may carry credentials: only the stripped form is ever logged (VEZHA-210)
    let shown = vezha_adapter_nats::strip_userinfo(&url);
    let config = connect_config(settings, url);
    match NatsEventBus::connect(&config, policy, Arc::new(AuthSealer::process_wide())).await {
        Ok(bus) => {
            let bus = Arc::new(bus);
            ComposedBus {
                bus: bus.clone(),
                nats: Some(bus),
            }
        }
        Err(vezha_adapter_nats::ConnectError::Unusable(e)) => {
            error!(%e, url = %shown, "NATS credentials or TLS settings are unusable; command relay disabled");
            ComposedBus::disabled()
        }
        Err(e @ vezha_adapter_nats::ConnectError::Address(_)) => {
            error!(%e, url = %shown, "the NATS address is unusable; command relay disabled");
            ComposedBus::disabled()
        }
    }
}

/// For the workers that start without a `Result` (they log and do not start on `None`): the bus from the environment, `None` when
/// there is no NATS to talk to (not configured, or unusable settings).
pub(crate) async fn worker_bus() -> Option<SharedBus> {
    let settings = match load_nats_settings() {
        Ok(settings) => settings,
        Err(e) => {
            error!(%e, "NATS configuration is unusable");
            return None;
        }
    };
    configured(&compose_bus(&settings).await.bus)
}

#[cfg(test)]
mod qa_mut_tests;
