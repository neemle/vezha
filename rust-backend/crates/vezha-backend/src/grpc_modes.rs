//! The root of the gRPC modes (ingress, enrolment, the agent hub).
//!
//! VEZHA-37 G1 split this file, which once held the whole of it, into children; since the last cut (G1k, step d8) the root
//! holds no item and no production event of its own: its `mod` lines name the children and its `use` lines are of three
//! kinds.
//!
//! 1. The crate-facing surface (VEZHA-37 F1a): the explicit `pub(crate) use child::{A, B};` lists below, of exactly the
//!    names that code OUTSIDE `grpc_modes` reads as `crate::grpc_modes::NAME`: `AgentHub`, `GrpcRuntimeState`,
//!    `TunnelGuard`, `ENROLMENT_OTP_MAX_ATTEMPTS`, five names of `hub_types`, the two server runners of `services` and the
//!    `crate::..` limiters and policy names the root always listed; the names that only test code outside the tree reads
//!    are `#[cfg(test)]` lists (a production build re-exports nothing for them). Only `GrpcRuntimeState` of
//!    `runtime_state` crosses: the bootstrap-token block is `pub(super)`, so it reaches the root's descendants only. A name
//!    is added here, and to `AUDITED_SURFACE` of `source_corpus/grpc_modes_tests/qa_f1a.rs`, in the commit that gives it
//!    an outside reader.
//! 2. The plain globs `use child::*;` (`agent_hub`, `agent_stream`, `enrolment`, `eviction`, `hub_types`, `nats_dispatch`,
//!    `runtime_state`, `services`, `tunnel_guard`, `util`): private to the root, which is a prelude, not a surface: they
//!    carry the names the root's OWN children read with `use super::*;` (a later step moves each child's imports into
//!    the child and retires the globs).
//! 3. The shared prelude every child reads with `use super::*;` (std, tokio, tonic, the crate's own modules).
//!
//! What stays below the production part is the `#[cfg(test)]` module declarations and two test seams: `proof_work` and
//! `emit_root_target_probe`, the one event whose log target is the root's own (`policy/qa_g1b_target_tests.rs`). See
//! `src/README.md` for the corpus and the runbook of a cut.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration as StdDuration;

use anyhow::{Context, Result};
use futures_util::Stream;
use tokio::sync::{Notify, RwLock, mpsc, oneshot};
use tokio_postgres::Client;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Code, Request, Response, Status};
use tracing::{debug, error, info, warn};
use uuid::Uuid;
#[cfg(test)]
use vezha_domain::policy::{
    GeoDecision, GeoLookup, GeoUndecided, IgnoreReason, IngestMode, IpMismatchPolicy,
};

use crate::datetime::{self, Timestamp};
pub(crate) use crate::enrolment_guard::{EnrolmentGuard, EnrolmentLimits};
use crate::fixed_status::fixed;
use crate::hello_text::{
    AGENT_VERSION_MAX_BYTES, HOSTNAME_MAX_BYTES, OTHER_TEXT_MAX_BYTES, sanitize_hello_text,
    stored_hello_text,
};
use crate::ingest_gate::IngestGate;
use crate::ingress_guard::StreamPermit;
pub(crate) use crate::ingress_guard::{IngressGuard, IngressLimits};
use crate::proto::v1 as grpc;
#[cfg(test)]
use crate::telemetry_ingest::TelemetryIngestStats;
use crate::telemetry_ingest::{Admission, StreamIngest, TelemetryIngestCounters};

mod agent_frames;
mod agent_hub;
mod agent_stream;
mod cleanup;
mod command_waiter_guard;
use command_waiter_guard::CommandWaiterGuard;
mod enrolment;
pub(crate) use enrolment::ENROLMENT_OTP_MAX_ATTEMPTS;
use enrolment::*;
#[cfg(test)]
pub(crate) use enrolment::{
    EnrolmentAttempt, EnrolmentOtp, HelloIdentity, IDENTITY_FIELD_MAX_BYTES, IdentityCause,
    LEGACY_HELLO_TEST_COUNTER, LegacyHelloPolicy, UNKNOWN_SERVER_PROOF_KEY,
    take_enrolment_otp_attempt, used_up_warning, validate_join_otp, validate_reconnect_otp,
    verify_hello_identity,
};
mod eviction;
mod hub_commands;
mod hub_config;
mod hub_ingest;
mod hub_publish;
mod hub_registration;
mod hub_tunnels;
mod hub_types;
pub(crate) mod identity_rotation;
mod local_directory;
pub(crate) use local_directory::LocalAgentDirectory;
mod local_link;
pub(crate) use local_link::LocalAgentLink;
mod local_tunnel;
#[cfg(test)]
pub(crate) use local_link::hub_error;
mod nats_dispatch;
use nats_dispatch::*;
#[cfg(test)]
pub(crate) use nats_dispatch::{command_reply_json, handle_nats_command, handle_nats_tunnel};
mod policy;
mod policy_wire;
mod runtime_state;
mod services;
mod tunnel_guard;
mod util;
mod viewer_join_guard;
#[cfg(test)]
pub(crate) use agent_frames::AgentFrameStats;
use agent_frames::{AgentFrameCounters, LastSeenRefresher, UnconsumedFrame};
pub(crate) use agent_hub::AgentHub;
#[cfg(test)]
pub(crate) use agent_hub::TunnelStep;
use agent_hub::*;
use agent_stream::*;
#[cfg(test)]
pub(crate) use cleanup::StreamCleanup;
#[cfg(not(test))]
use cleanup::StreamCleanup;
use eviction::*;
use hub_types::*;
#[cfg(test)]
pub(crate) use hub_types::{
    AGENT_SEND_TIMEOUT, AGENT_STUCK_ERROR, EVICTION_FLAP_MAX, EVICTION_FLAP_WINDOW,
    EVICTION_SEND_TIMEOUT, HUB_COMMAND_TIMED_OUT, HUB_NOT_CONNECTED, HUB_SEND_FAILED,
    LiveSessionCounts, NatsSessionRecord, SESSION_EVICTED_OWNER_ENDED_REASON,
    SESSION_EVICTED_REASON, StreamGeneration, StreamRegistration, TUNNEL_SEND_TIMEOUT,
};
pub(crate) use hub_types::{
    COMMAND_WAITER_DROPPED, HubErrorKind, SESSION_ENDED_CLOSE_REASON, TunnelKind, TunnelOutVerdict,
};
use policy::run_policy_loop;
#[cfg(test)]
use policy::{
    GEO_UNDECIDED_TEXT, GeoUndecidedStatus, load_geo_facts, lookup_geo_place, resolve_server_policy,
};
#[cfg(test)]
pub(crate) use policy::{ServerPolicy, compute_license_days, pin_writes_tried, send_policy_update};
pub(crate) use policy::{load_licence_of_server, resolve_hello_policy, settle_hello_pin};
#[cfg(test)]
pub(crate) use policy_probes::{
    check_geo_blocks_probe, lookup_geo_place_probe, resolve_server_policy_probe,
};
use policy_wire::{wire_ignore_reason, wire_ingest_mode, wire_ip_mismatch_policy};
pub(crate) use runtime_state::GrpcRuntimeState;
use runtime_state::*;
use services::*;
#[cfg(test)]
pub(crate) use services::{
    AGENT_STREAM_MAX_DECODING_MESSAGE_SIZE, AGENT_STREAM_MAX_ENCODING_MESSAGE_SIZE,
    ENROLLMENT_MAX_DECODING_MESSAGE_SIZE, TUNNEL_FRAME_MAX_BYTES,
};
pub(crate) use services::{run_enrollment_server, run_ingress_server};
#[cfg(test)]
pub(crate) use tunnel_guard::TunnelGuard;
use tunnel_guard::*;
use util::*;
use viewer_join_guard::{ViewerJoinGuard, counter_of, release_viewer};

// (TASK-039-A) The hardcoded DEV_CLIENT_CERT_PEM / DEV_CLIENT_KEY_PEM
// / DEV_CA_CERT_PEM constants were removed in v1.11.25. Agent client
// certificates are now signed by an internal CA persisted in the
// `ca_credentials` table — see `crate::ca`. The CA private key never
// leaves the backend's DB; per-agent certs are minted on demand
// inside the `mint_cert` enrollment RPC.
#[cfg(test)]
mod ip_resolution_tests;

#[cfg(test)]
mod db_outage_tests;

#[cfg(test)]
mod enrolment_retry_tests;

#[cfg(test)]
mod pool_cooldown_tests;

#[cfg(test)]
mod nats_auth_handler_tests;

#[cfg(test)]
mod tunnel_consumer_tests;

#[cfg(test)]
mod tunnel_closed_tests;

#[cfg(test)]
mod tunnel_end_tests;

#[cfg(test)]
mod tunnel_gateway_golden_tests;

#[cfg(test)]
mod qa_o5c_diff_tests;

#[cfg(test)]
mod tunnel_generation_tests;

#[cfg(test)]
mod input_mode_tests;

#[cfg(test)]
mod tunnel_out_ownership_tests;

#[cfg(test)]
pub(crate) mod tunnel_out_qa_tests;

#[cfg(test)]
mod agent_frames_tests;

#[cfg(test)]
mod hello_refusal_tests;

#[cfg(test)]
mod policy_loop_bound_tests;

#[cfg(test)]
mod identity_rotation_sweep_tests;

#[cfg(test)]
mod message_limits_tests;

#[cfg(test)]
mod command_waiter_tests;

#[cfg(test)]
mod mint_token_tests;

#[cfg(test)]
mod ingest_gate_binding_tests;

#[cfg(test)]
mod stream_cleanup_order_tests;

#[cfg(test)]
mod client_cert_tests;

#[cfg(test)]
mod mcp_capabilities_tests;

#[cfg(test)]
mod policy_probes;

#[cfg(test)]
mod policy_wire_tests;

#[cfg(test)]
mod viewer_join_o6c_qa_tests;
#[cfg(test)]
mod viewer_join_o6c_tests;
#[cfg(test)]
mod viewer_join_o6d_qa_tests;
#[cfg(test)]
mod viewer_join_o6d_tests;
#[cfg(test)]
mod viewer_join_qa_tests;
#[cfg(test)]
mod viewer_join_tests;

/// Test seam (VEZHA-37 G1k, step d8): no production event stays in the root, so the log target of the root itself
/// (`vezha_backend::grpc_modes`) is pinned on this one `warn!` (`policy/qa_g1b_target_tests.rs`). It stands above the
/// inline `proof_work` module: an item below an inline test module is clippy's `items_after_test_module`.
#[cfg(test)]
pub(crate) fn emit_root_target_probe(marker: Uuid) {
    warn!(%marker, "grpc root target probe");
}

/// Test seam (VEZHA-176 QA): counts, per thread, the proof computations and comparisons of
/// [`check_identity_proof`] and remembers the key of the last computation, so that a test can
/// assert that every refusal branch did the work and used a key, instead of reading the source.
#[cfg(test)]
pub(crate) mod proof_work {
    use std::cell::RefCell;

    #[derive(Debug, Default, Clone, PartialEq, Eq)]
    pub(crate) struct ProofWork {
        pub(crate) macs: u32,
        pub(crate) compares: u32,
        pub(crate) last_key: Vec<u8>,
    }

    thread_local! {
        static WORK: RefCell<ProofWork> = RefCell::new(ProofWork::default());
    }

    pub(super) fn record_mac(key: &[u8]) {
        WORK.with(|w| {
            let mut w = w.borrow_mut();
            w.macs += 1;
            w.last_key = key.to_vec();
        });
    }

    pub(super) fn record_compare() {
        WORK.with(|w| w.borrow_mut().compares += 1);
    }

    /// The work done on this thread since the last call (and resets it).
    pub(crate) fn take() -> ProofWork {
        WORK.with(|w| std::mem::take(&mut *w.borrow_mut()))
    }
}
