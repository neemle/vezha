//! VEZHA-36 O1b: the vocabulary of the backend's NATS call sites over the `EventBus` port: ONE function per kind of message, each
//! building its subject with the builder of the subject registry (`vezha_application::Subjects`) and handing the payload to the
//! bus. Nothing here spells a subject: the registry is the one place that does (`ci/arch/architecture.toml`, rule `infra-literal-nats`),
//! and whether a payload is sealed is the registry's rule too, applied by the adapter (`Subjects::seal_of`, `vezha-adapter-nats`):
//! the call sites no longer call `nats_auth::publish` or `open`.
//!
//! A subject the registry refuses (a session id or a frame kind with a dot, a wildcard or whitespace: `format!` would have published
//! it) is a failed publish / subscribe like any other: the call site's own failure path runs (the session ends, the frame is dropped)
//! and the one bounded warning is the caller's. Every value the call sites pass is made by the server (a UUID) or a constant, so
//! this is a bug when it happens, never input (`## VEZHA-36 O1a QA and TL review`, F11).

use bytes::Bytes;
use uuid::Uuid;
use vezha_application::{
    BusError, EventBus, Subject, SubjectError, SubjectPattern, Subjects, Subscription,
};

/// A live subscription as the call sites hold it.
pub(crate) type BusSubscription = Box<dyn Subscription>;

/// The event bus port as the call sites hold it: one per process (`AppState::ports.bus`, `GrpcRuntimeState::nats`, the argument of the
/// two workers). Defined HERE, in the application-layer module that speaks it, so that the evaluator and the notification worker name
/// no backend type (the arch layers: application -> backend is not an edge); `app_state` re-exports it as `crate::SharedBus`. A holder
/// that must tell "no NATS in this deployment" from "NATS is down" keeps an `Option<SharedBus>` made by `app_state::configured`.
pub(crate) type SharedBus = std::sync::Arc<dyn EventBus>;

fn refused_publish(error: SubjectError) -> BusError {
    BusError::PublishFailed(format!("the subject is refused: {error}"))
}

fn refused_subscribe(error: SubjectError) -> BusError {
    BusError::SubscribeFailed(format!("the subject is refused: {error}"))
}

async fn publish_to(
    bus: &dyn EventBus,
    subject: Result<Subject, SubjectError>,
    payload: impl Into<Bytes>,
) -> Result<(), BusError> {
    let subject = subject.map_err(refused_publish)?;
    bus.publish(&subject, payload.into()).await
}

async fn listen(
    bus: &dyn EventBus,
    pattern: Result<SubjectPattern, SubjectError>,
) -> Result<BusSubscription, BusError> {
    let pattern = pattern.map_err(refused_subscribe)?;
    bus.subscribe(&pattern).await
}

// ------------------------------------------------------------------------------------------------ sealed families

/// `cmd`: a command for the agent behind `server`, no reply wanted (the agent upgrade). The request form is `bus.request`.
pub(crate) async fn publish_cmd(
    bus: &dyn EventBus,
    server: Uuid,
    payload: impl Into<Bytes>,
) -> Result<(), BusError> {
    publish_to(bus, Ok(Subjects::cmd(server)), payload).await
}

/// `config`: the on-demand collector push of the business node for the agent behind `server`.
pub(crate) async fn publish_config(
    bus: &dyn EventBus,
    server: Uuid,
    payload: impl Into<Bytes>,
) -> Result<(), BusError> {
    publish_to(bus, Ok(Subjects::config(server)), payload).await
}

/// `tunnel` (to the agent): one frame of the browser session `session` for the agent behind `server`.
pub(crate) async fn publish_to_agent(
    bus: &dyn EventBus,
    server: Uuid,
    session: &str,
    kind: &str,
    payload: impl Into<Bytes>,
) -> Result<(), BusError> {
    publish_to(
        bus,
        Subjects::tunnel_to_agent(server, session, kind),
        payload,
    )
    .await
}

/// `tunnel-out`: one frame (or a `closed` / `ended` marker) of the agent behind `server` for the browser node of `session`.
pub(crate) async fn publish_tunnel_out(
    bus: &dyn EventBus,
    session: &str,
    kind: &str,
    server: Uuid,
    payload: impl Into<Bytes>,
) -> Result<(), BusError> {
    publish_to(bus, Subjects::tunnel_out(session, kind, server), payload).await
}

/// `tunnel-mode`: the echo mode of the PTY of `session`, one byte, for the browser node.
pub(crate) async fn publish_tunnel_mode(
    bus: &dyn EventBus,
    session: &str,
    server: Uuid,
    payload: impl Into<Bytes>,
) -> Result<(), BusError> {
    publish_to(bus, Subjects::tunnel_mode(session, server), payload).await
}

// ------------------------------------------------------------------------------------------------ plain families

/// `telemetry.accepted`: a sample the ingress node accepted, for the evaluator.
pub(crate) async fn publish_telemetry(
    bus: &dyn EventBus,
    payload: impl Into<Bytes>,
) -> Result<(), BusError> {
    publish_to(bus, Ok(Subjects::telemetry_accepted()), payload).await
}

/// `alert_rules.changed`: a node wrote an alert rule or group of a cluster.
pub(crate) async fn publish_rules_changed(
    bus: &dyn EventBus,
    payload: impl Into<Bytes>,
) -> Result<(), BusError> {
    publish_to(bus, Ok(Subjects::alert_rules_changed()), payload).await
}

/// `alert-evaluator.presence`: the beat of an evaluator.
pub(crate) async fn publish_presence(
    bus: &dyn EventBus,
    payload: impl Into<Bytes>,
) -> Result<(), BusError> {
    publish_to(bus, Ok(Subjects::presence()), payload).await
}

/// `incident.started`.
pub(crate) async fn publish_incident_started(
    bus: &dyn EventBus,
    payload: impl Into<Bytes>,
) -> Result<(), BusError> {
    publish_to(bus, Ok(Subjects::incident_started()), payload).await
}

/// `incident.resolved`.
pub(crate) async fn publish_incident_resolved(
    bus: &dyn EventBus,
    payload: impl Into<Bytes>,
) -> Result<(), BusError> {
    publish_to(bus, Ok(Subjects::incident_resolved()), payload).await
}

/// `notification.request`.
pub(crate) async fn publish_notification_request(
    bus: &dyn EventBus,
    payload: impl Into<Bytes>,
) -> Result<(), BusError> {
    publish_to(bus, Ok(Subjects::notification_request()), payload).await
}

// ------------------------------------------------------------------------------------------------ subscriptions

/// The commands for the agent behind `server` (the ingress node's listener).
pub(crate) async fn subscribe_cmd(
    bus: &dyn EventBus,
    server: Uuid,
) -> Result<(BusSubscription, Subject), BusError> {
    let subject = Subjects::cmd(server);
    let sub = listen(bus, Ok(SubjectPattern::exact(&subject))).await?;
    Ok((sub, subject))
}

/// The config pushes for the agent behind `server`.
pub(crate) async fn subscribe_config(
    bus: &dyn EventBus,
    server: Uuid,
) -> Result<(BusSubscription, Subject), BusError> {
    let subject = Subjects::config(server);
    let sub = listen(bus, Ok(SubjectPattern::exact(&subject))).await?;
    Ok((sub, subject))
}

/// Every browser frame for the agent behind `server` (`vezha.tunnel.<server>.>`).
pub(crate) async fn subscribe_tunnel_to_agent(
    bus: &dyn EventBus,
    server: Uuid,
) -> Result<(BusSubscription, SubjectPattern), BusError> {
    let pattern = Subjects::tunnel_to_agent_all(server);
    let sub = listen(bus, Ok(pattern.clone())).await?;
    Ok((sub, pattern))
}

/// Every frame the agents publish for the browser session `session` (`vezha.tunnel-out.<session>.>`).
pub(crate) async fn subscribe_tunnel_out(
    bus: &dyn EventBus,
    session: &str,
) -> Result<BusSubscription, BusError> {
    listen(bus, Subjects::tunnel_out_session(session)).await
}

/// The echo mode messages for the browser session `session`.
pub(crate) async fn subscribe_tunnel_mode(
    bus: &dyn EventBus,
    session: &str,
) -> Result<BusSubscription, BusError> {
    listen(bus, Subjects::tunnel_mode_session(session)).await
}

/// The telemetry the ingress nodes accepted (the evaluator).
pub(crate) async fn subscribe_telemetry(bus: &dyn EventBus) -> Result<BusSubscription, BusError> {
    listen(
        bus,
        Ok(SubjectPattern::exact(&Subjects::telemetry_accepted())),
    )
    .await
}

/// The rule-change announcements (the evaluator).
pub(crate) async fn subscribe_rules_changed(
    bus: &dyn EventBus,
) -> Result<BusSubscription, BusError> {
    listen(
        bus,
        Ok(SubjectPattern::exact(&Subjects::alert_rules_changed())),
    )
    .await
}

/// The beats of the evaluators.
pub(crate) async fn subscribe_presence(bus: &dyn EventBus) -> Result<BusSubscription, BusError> {
    listen(bus, Ok(SubjectPattern::exact(&Subjects::presence()))).await
}

/// The notification requests (the notification worker).
pub(crate) async fn subscribe_notification_request(
    bus: &dyn EventBus,
) -> Result<BusSubscription, BusError> {
    listen(
        bus,
        Ok(SubjectPattern::exact(&Subjects::notification_request())),
    )
    .await
}
