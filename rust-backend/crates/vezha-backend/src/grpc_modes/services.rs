use super::*;

/// The largest message the `AgentControl` service DECODES from an agent, in bytes of one gRPC
/// message (VEZHA-148). It is the same 4 MiB tonic applied silently before; it is written down
/// because it is a decision, and because it binds BEFORE any identity exists: the hello is read
/// under it, so every unauthenticated stream can make the hub buffer this much (at most
/// `MAX_UNAUTHENTICATED_STREAMS_PER_PEER` streams per peer, `ingress_guard.rs`). That is the
/// reason it is not raised.
///
/// Why it is enough: the largest message an agent sends on purpose is below 3 MiB. The agent caps
/// its own answers: a forensic or integrity report chunk is read at most 2 MiB and sent as base64
/// (2 MiB * 4 / 3 = 2.67 MiB plus a JSON envelope of about 100 bytes); a docker log answer is cut
/// to `DOCKER_LOGS_MAX_OUTPUT_BYTES` (3 MiB, `agent/src/process/docker.rs`) since this ticket;
/// a terminal read is 4 KiB, a VNC frame 50 to 150 KB, a telemetry sample is bounded by the TOPN
/// of process groups (tens of KB), and the backend drops a sample of more than
/// `MAX_METRICS_PER_SAMPLE` metrics anyway.
///
/// What a message over it does is fixed by tonic and cannot be survived: the length is checked
/// when the 5-byte frame header is read, before one byte of the body is buffered, and the read
/// fails with `OutOfRange`; `Streaming` yields that error once and then ends, because the
/// framing of the call is lost. The stream therefore ends, with the status `[0x000C0018]` and
/// the counter `unreadable_frames` (VEZHA-173): see `run_agent_loop`. An agent older than this
/// ticket that answers a docker log request with more than 4 MiB is told that status and
/// reconnects, as before.
pub(crate) const AGENT_STREAM_MAX_DECODING_MESSAGE_SIZE: usize = 4 * 1024 * 1024;

/// The largest message the `AgentControl` service ENCODES for an agent, in bytes. 4 MiB is the
/// limit every deployed agent decodes with (tonic's default; the agent sets none), so nothing
/// larger can ever be read by one: with no limit here the hub would write a message (up to the
/// 64 MiB a browser frame may be) that ends the AGENT's stream when it reads it. With it, tonic
/// refuses the message when it is encoded, before it is written. Everything the backend sends on
/// purpose is far below it (a command is a few parameters; a policy or a configuration, a few
/// KB), and the only message of free size, the tunnel frame, is checked BEFORE it is queued
/// ([`TUNNEL_FRAME_MAX_BYTES`]) so that this limit stays a backstop.
pub(crate) const AGENT_STREAM_MAX_ENCODING_MESSAGE_SIZE: usize = 4 * 1024 * 1024;

/// The room kept for the message around the bytes of a tunnel frame (the session id, the action,
/// the oneof tags and the length prefixes): a session id is a UUID, so 4 KiB is generous.
const TUNNEL_FRAME_ENVELOPE_BYTES: usize = 4 * 1024;

/// The most bytes of one terminal or VNC frame the hub sends to an agent in ONE message
/// (VEZHA-148). A browser frame is forwarded as one gRPC message and axum accepts 64 MiB: a frame
/// over this could only end the agent's stream (the agent decodes 4 MiB at most). Keystrokes,
/// pastes and RFB input are far smaller. The sender gets an error, the tunnel session ends as
/// for any failed send, and the agent's stream is untouched.
pub(crate) const TUNNEL_FRAME_MAX_BYTES: usize =
    AGENT_STREAM_MAX_ENCODING_MESSAGE_SIZE - TUNNEL_FRAME_ENVELOPE_BYTES;

/// The `Enrollment` service DECODES requests of at most this many bytes (VEZHA-148). It is
/// called before any identity exists, so the limit is what an anonymous caller can make the
/// process buffer per call; tonic's 4 MiB was never needed. A request is a code, a UUID and four
/// short texts that the backend itself cuts to 253 bytes and fewer; the tests send a 100 000-byte
/// text, so the limit is 1 MiB, not 64 KiB. An over-limit request is answered by `OutOfRange`
/// and the fixed text of [`scrub_decode_status`].
pub(crate) const ENROLLMENT_MAX_DECODING_MESSAGE_SIZE: usize = 1024 * 1024;

/// The `Enrollment` service ENCODES responses of at most this many bytes: the largest is the
/// certificate answer (three PEM documents, a few KB).
pub(crate) const ENROLLMENT_MAX_ENCODING_MESSAGE_SIZE: usize = 1024 * 1024;

pub async fn run_enrollment_server<F>(
    bind_addr: SocketAddr,
    state: Arc<GrpcRuntimeState>,
    shutdown: F,
) -> Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    // VEZHA-181: pending identity secrets nobody asked about are expired (and audited) here; the
    // task ends with the server.
    let _sweeper = identity_rotation::spawn_sweeper(state.clone());
    let service = EnrollmentGrpcService { state };
    info!(%bind_addr, "enrollment mode started");

    tonic::transport::Server::builder()
        .add_service(ScrubDecodeStatus(
            grpc::enrollment_server::EnrollmentServer::new(service)
                .max_decoding_message_size(ENROLLMENT_MAX_DECODING_MESSAGE_SIZE)
                .max_encoding_message_size(ENROLLMENT_MAX_ENCODING_MESSAGE_SIZE),
        ))
        .serve_with_shutdown(bind_addr, shutdown)
        .await
        .context("enrollment gRPC server terminated with error")
}

/// The one text an unauthenticated caller of a unary Enrollment method is told when its request
/// cannot be read (VEZHA-176 QA).
const UNREADABLE_REQUEST_TEXT: &str = "[0x000C0017] request could not be read";

/// tonic decodes the request of a unary method BEFORE the handler runs, and answers a request it
/// cannot decode with its own status: `failed to decode Protobuf message: JoinWithOtpRequest.otp:
/// invalid string value ...` (the message type, the field, the decoder's words) or `decoded
/// message length too large: found N bytes, the limit is: 4194304 bytes`. The Enrollment methods
/// are called before any identity exists, so that text is the same class of leak as the first
/// message of the agent stream ([`read_first_message`]): it says nothing to an agent and
/// describes the build. This layer keeps the gRPC code of such an answer and replaces its text
/// with [`UNREADABLE_REQUEST_TEXT`]. A refusal our own handlers make is never touched: none of
/// their texts starts with tonic's words.
fn scrub_decode_status<B>(mut response: axum::http::Response<B>) -> axum::http::Response<B> {
    let headers = response.headers_mut();
    let is_decode_failure = match (
        headers.get("grpc-status").and_then(|v| v.to_str().ok()),
        headers.get("grpc-message").and_then(|v| v.to_str().ok()),
    ) {
        (Some("13"), Some(message)) => message
            .replace("%20", " ")
            .starts_with("failed to decode Protobuf message"),
        (Some("11"), Some(message)) => message
            .replace("%20", " ")
            .contains("decoded message length too large"),
        _ => false,
    };
    if is_decode_failure {
        warn!("enrolment: a request could not be read (undecodable or over the size limit)");
        // (spaces percent-encoded, as `grpc-message` carries them)
        if let Ok(text) =
            axum::http::HeaderValue::from_str(&UNREADABLE_REQUEST_TEXT.replace(' ', "%20"))
        {
            headers.insert("grpc-message", text);
        }
    }
    response
}

/// The Enrollment service with [`scrub_decode_status`] applied to every response (a thin wrapper
/// built on tonic's own re-exports: no new dependency).
#[derive(Clone)]
struct ScrubDecodeStatus<S>(S);

impl<S: tonic::server::NamedService> tonic::server::NamedService for ScrubDecodeStatus<S> {
    const NAME: &'static str = S::NAME;
}

impl<S, B> tonic::codegen::Service<tonic::codegen::http::Request<B>> for ScrubDecodeStatus<S>
where
    S: tonic::codegen::Service<
            tonic::codegen::http::Request<B>,
            Response = tonic::codegen::http::Response<tonic::body::Body>,
        >,
    S::Future: Send + 'static,
    S::Error: 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = tonic::codegen::BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(
        &mut self,
        cx: &mut tonic::codegen::Context<'_>,
    ) -> tonic::codegen::Poll<Result<(), Self::Error>> {
        self.0.poll_ready(cx)
    }

    fn call(&mut self, request: tonic::codegen::http::Request<B>) -> Self::Future {
        let future = self.0.call(request);
        Box::pin(async move { future.await.map(scrub_decode_status) })
    }
}

pub async fn run_ingress_server<F>(
    bind_addr: SocketAddr,
    state: Arc<GrpcRuntimeState>,
    shutdown: F,
) -> Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    // VEZHA-22 (A): a typo in LEGACY_HELLO_POLICY stops the start, it is never guessed
    let legacy_policy =
        LegacyHelloPolicy::parse(std::env::var("LEGACY_HELLO_POLICY").ok().as_deref())
            .map_err(|message| anyhow::anyhow!(message))?;
    let service = AgentControlGrpcService { state };
    info!(%bind_addr, ?legacy_policy, "ingress mode started (h2c)");

    // Single h2c listener — Traefik handles TLS termination and
    // forwards plain h2c to us. Application-layer identity proof
    // (TASK-039-A's residual concern) is tracked separately.
    //
    // h2 flow-control windows. Defaults (64 KiB) starve the agent's
    // bidirectional stream when VNC frames (50-150 KB JPEG each)
    // exceed the per-stream window: the agent waits for our
    // WINDOW_UPDATE before sending more, the stream stalls, and we
    // eventually RST_STREAM with a generic "h2 protocol error". The
    // agent applies matching client-side bumps in build_channel().
    // Without both sides, only one direction benefits.
    tonic::transport::Server::builder()
        .http2_keepalive_interval(Some(std::time::Duration::from_secs(15)))
        .http2_keepalive_timeout(Some(std::time::Duration::from_secs(20)))
        .initial_stream_window_size(4 * 1024 * 1024)
        .initial_connection_window_size(8 * 1024 * 1024)
        .add_service(
            grpc::agent_control_server::AgentControlServer::new(service)
                .max_decoding_message_size(AGENT_STREAM_MAX_DECODING_MESSAGE_SIZE)
                .max_encoding_message_size(AGENT_STREAM_MAX_ENCODING_MESSAGE_SIZE),
        )
        .serve_with_shutdown(bind_addr, shutdown)
        .await
        .context("ingress gRPC server terminated with error")
}

#[derive(Clone)]
pub(super) struct EnrollmentGrpcService {
    pub(super) state: Arc<GrpcRuntimeState>,
}

impl EnrollmentGrpcService {
    /// The failure-limit key of the caller of `request` (VEZHA-230): its TCP peer and the
    /// metadata it sent decide, through `TRUSTED_PROXY_COUNT` (`client_ip.rs`); `None` when the
    /// callers cannot be told apart and the per-peer limit must not apply.
    fn peer_key<T>(&self, request: &Request<T>) -> Option<String> {
        let guard = &self.state.enrolment_guard;
        let headers = request.metadata().clone().into_headers();
        guard.peer_key(&headers, request.remote_addr(), guard.now().1)
    }

    /// `peer` is the failure-limit key of the caller (`EnrolmentGuard::peer_key`), `None` when it
    /// cannot be told apart.
    pub(super) async fn do_join_with_otp(
        &self,
        payload: &grpc::JoinWithOtpRequest,
        peer: Option<&str>,
    ) -> Result<Response<grpc::JoinWithOtpResponse>, Status> {
        let cluster_id = parse_uuid(&payload.cluster_id, "[0x000C000C] invalid cluster_id")?;
        // A peer that has used up its failures is refused here, BEFORE any code is touched
        // (VEZHA-230): its guesses take no attempt from the stored code, so a flood from one
        // address cannot lock the code of a cluster whose id it knows. The answer is the one of
        // every other refusal.
        let guard = &self.state.enrolment_guard;
        let (now, now_instant) = guard.now();
        if guard.peer_throttled(peer, now_instant) {
            return Err(fixed(Code::NotFound, "[0x000C0002] Invalid or expired OTP"));
        }
        // The code check is the ONLY step that is run again after a closed connection (VEZHA-231):
        // it is one statement that takes the attempt, so a statement that never ran took none.
        // Nothing after it is retried, whatever the error was: the attempt is counted once the
        // right code is compared, and the redeem below spends the code (a retry that came after
        // a first redeem validated the same code again and made a SECOND server, VEZHA-231).
        let this = self;
        let otp = payload.otp.as_str();
        let cooldown = guard.limits().lock_cooldown_seconds;
        let valid = retry_once_if_closed(&self.state.business_db, "join_with_otp", || async move {
            let db = this.state.db().await?;
            // the owner gate (VEZHA-163): before the code is touched; false answers as a wrong code
            if !cluster_owner_may_run_agents(&db, cluster_id).await? {
                return Ok(false);
            }
            validate_join_otp(&db, cluster_id, otp, now, cooldown).await
        })
        .await?;
        if !valid {
            // counted once per request (the retry above is inside the check, not around this)
            guard.record_peer_failure(peer, now_instant);
            return Err(fixed(Code::NotFound, "[0x000C0002] Invalid or expired OTP"));
        }

        let mut db = self.state.db().await?;
        let (cluster_name, owner_id) = fetch_cluster_info(&db, cluster_id).await?;
        // The client's text is bounded and cleaned only now, once the code is accepted, and never
        // logged (VEZHA-169): a hostname with nothing left takes the default name.
        let hostname = non_empty_or(
            sanitize_hello_text(&payload.hostname, HOSTNAME_MAX_BYTES),
            "unknown",
        );
        let os = sanitize_hello_text(&payload.os, OTHER_TEXT_MAX_BYTES);
        let server_id = Uuid::new_v4();
        // VEZHA-166: the code is spent, the server created and its trial licence issued by ONE
        // statement, so exactly one of any number of joins with one code wins, and a join that
        // fails anywhere leaves no server, no licence and the code unspent. The code check above
        // only compared; a join that lost the race to spend the code is answered, and counted
        // against the peer, exactly like a used code.
        // The redeem spends the STORED code (`DELETE ... WHERE otp = $2`), so it is given the
        // normalised form the check accepted, not the typed text (VEZHA-233: lower case, hyphens
        // and spaces are accepted by the check and would never match the stored raw code).
        let otp = crate::enrolment_code::normalize(&payload.otp);
        let redeemed = redeem_join_otp(
            &mut db,
            JoinRedeem {
                cluster_id,
                otp: &otp,
                now,
                server_id,
                owner_id,
                hostname: &hostname,
                // the sanitised value computed above (VEZHA-169), never the request's text
                os: &os,
            },
        )
        .await?;
        if !redeemed {
            guard.record_peer_failure(peer, now_instant);
            return Err(fixed(Code::NotFound, "[0x000C0002] Invalid or expired OTP"));
        }

        drop(db);
        let bootstrap_token = self.state.issue_bootstrap_token(server_id).await?;
        let response = grpc::JoinWithOtpResponse {
            server_id: server_id.to_string(),
            bootstrap_token,
            pinned_ip: String::new(),
            cluster_name,
        };
        Ok(Response::new(response))
    }

    pub(super) async fn do_reconnect_with_otp(
        &self,
        payload: &grpc::ReconnectWithOtpRequest,
        peer: Option<&str>,
    ) -> Result<Response<grpc::ReconnectWithOtpResponse>, Status> {
        let server_id = parse_uuid(&payload.server_id, "[0x000C000C] invalid server_id")?;
        // As in `do_join_with_otp`: a throttled peer is refused before any code is touched.
        let guard = &self.state.enrolment_guard;
        let (now, now_instant) = guard.now();
        if guard.peer_throttled(peer, now_instant) {
            return Err(fixed(Code::NotFound, "[0x000C0003] Invalid or expired OTP"));
        }
        // As in `do_join_with_otp`: only the code check is run again after a closed connection.
        let this = self;
        let otp = payload.reconnect_otp.as_str();
        let cooldown = guard.limits().lock_cooldown_seconds;
        let valid = retry_once_if_closed(
            &self.state.business_db,
            "reconnect_with_otp",
            || async move {
                let db = this.state.db().await?;
                // the owner gate (VEZHA-163): before the code is touched; false answers as a wrong code
                if !server_owner_may_run_agents(&db, server_id).await? {
                    return Ok(false);
                }
                validate_reconnect_otp(&db, server_id, otp, now, cooldown).await
            },
        )
        .await?;
        if !valid {
            guard.record_peer_failure(peer, now_instant);
            return Err(fixed(Code::NotFound, "[0x000C0003] Invalid or expired OTP"));
        }

        let db = self.state.db().await?;
        ensure_server_exists(&db, server_id).await?;
        consume_reconnect_otp(&db, server_id).await?;

        drop(db);
        let bootstrap_token = self.state.issue_bootstrap_token(server_id).await?;
        Ok(Response::new(grpc::ReconnectWithOtpResponse {
            bootstrap_token,
        }))
    }
}

#[tonic::async_trait]
impl grpc::enrollment_server::Enrollment for EnrollmentGrpcService {
    async fn join_with_otp(
        &self,
        request: Request<grpc::JoinWithOtpRequest>,
    ) -> Result<Response<grpc::JoinWithOtpResponse>, Status> {
        // The one retry after a closed connection is inside `do_join_with_otp`, around the code
        // check only (VEZHA-231); a whole-request retry made a second server.
        let peer = self.peer_key(&request);
        let payload = request.into_inner();
        self.state
            .within_db_bound(self.do_join_with_otp(&payload, peer.as_deref()))
            .await
    }

    async fn reconnect_with_otp(
        &self,
        request: Request<grpc::ReconnectWithOtpRequest>,
    ) -> Result<Response<grpc::ReconnectWithOtpResponse>, Status> {
        let peer = self.peer_key(&request);
        let payload = request.into_inner();
        self.state
            .within_db_bound(self.do_reconnect_with_otp(&payload, peer.as_deref()))
            .await
    }

    async fn mint_cert(
        &self,
        request: Request<grpc::MintCertRequest>,
    ) -> Result<Response<grpc::MintCertResponse>, Status> {
        let peer = self.peer_key(&request);
        // VEZHA-177: the forwarded certificate is looked at for a renewal only (`None` in `off`)
        let cert_headers = self.state.client_cert_headers(request.metadata());
        let payload = request.into_inner();
        // VEZHA-178: a request without a bootstrap token that carries the fields of a proof is a
        // RENEWAL (authorised by the agent's current identity secret). Every other request,
        // including every request of a deployed agent (which sets the token and nothing else) and
        // an empty one, takes the unchanged path below.
        if identity_rotation::is_renewal_request(&payload) {
            return self
                .do_renew_mint(&payload, peer.as_deref(), cert_headers.as_ref())
                .await;
        }
        let token = payload.bootstrap_token.as_str();
        // The token is TAKEN here (single use under concurrency: one taker, whatever the number
        // of parallel calls) and goes back only when the database work below fails
        // (VEZHA-252): an outage used to cost the agent its token, and the retry answered
        // `[0x000C0004]`. A successful mint, and every answer that says the token cannot be
        // used, leaves it spent. A call that is dropped before it answers (its caller went) gives
        // it back only while no identity secret could have been stored (`TakenToken`).
        let Some(session) = self.state.consume_bootstrap_token(token).await? else {
            return Err(fixed(
                Code::Unauthenticated,
                "[0x000C0004] Invalid bootstrap token",
            ));
        };
        let server_id = session.server_id;
        let mut taken = TakenToken {
            state: (*self.state).clone(),
            token: token.to_string(),
            session: Some(session),
            on_drop: true,
        };

        let minted = async {
            // Confirm the server still exists (the bootstrap window may
            // outlive an admin-side delete). Holding the DB guard across
            // the CA path is fine — `ensure_ca_credentials` uses its own
            // connection.
            // (each database step of this call is bounded, `within_db_bound`: VEZHA-251 QA)
            let refusal = self
                .state
                .within_db_bound(async {
                    let db = self.state.db().await?;
                    // the owner gate (VEZHA-163): a token issued while the owner was in good
                    // standing (it lives 30 minutes) mints nothing once the owner is out. The
                    // caller is told what it is told for any token that cannot be used (the
                    // token is spent either way), never the owner's state; a failing lookup
                    // fails closed (and gives the token back: VEZHA-252).
                    if !server_owner_may_run_agents(&db, server_id).await? {
                        return Ok(Some(fixed(
                            Code::Unauthenticated,
                            "[0x000C0004] Invalid bootstrap token",
                        )));
                    }
                    match ensure_server_exists(&db, server_id).await {
                        Ok(()) => Ok(None),
                        // the server is gone: the token cannot be used (a failing lookup is
                        // `Internal`, never `NotFound`)
                        Err(gone) if gone.code() == Code::NotFound => Ok(Some(gone)),
                        Err(err) => Err(err),
                    }
                })
                .await
                .map_err(|err| (err, TokenFate::Restored))?;
            if let Some(refusal) = refusal {
                return Err((refusal, TokenFate::Spent));
            }

            // TASK-039-A — sign with the internal CA stored in DB,
            // replacing the previous DEV constants. `ca()` is cached
            // process-wide; first call seeds the row.
            let ca = self
                .state
                .within_db_bound(self.state.ca())
                .await
                .map_err(|err| (err, TokenFate::Restored))?;
            let minted = crate::ca::mint_agent_cert(&ca, server_id).map_err(|e| {
                error!(%server_id, ?e, "agent cert mint failed");
                (
                    fixed(Code::Internal, "[0x000C0011] cert minting failed"),
                    TokenFate::Spent,
                )
            })?;

            // TASK-039-A residual — generate and persist a fresh 32-byte
            // HMAC secret. Returned to the agent in the response so it
            // can sign every Hello with it. Set by an enrolment mint (current at once; an admin reconnect clears a pending rotation); a renewal is `do_renew_mint` (VEZHA-178 / 181).
            let identity_secret: [u8; 32] = {
                use rand::RngCore;
                let mut buf = [0u8; 32];
                rand::rng().fill_bytes(&mut buf);
                buf
            };
            taken.secret_may_be_stored();
            self.state
                .within_db_bound(async {
                    let db = self.state.db().await?;
                    // ONE statement: the secret is stored and the `AgentCertMint` row is
                    // written from the updated row (VEZHA-167), so the row exists if and only
                    // if the secret was stored; the actor is the server (`actor_type`
                    // 'Agent', `actor_id` is NOT NULL), the metadata its two ids and never
                    // the secret. A failing audit insert fails the statement: the secret is
                    // not stored and the token comes back (the same `[0x000C0012]` as a
                    // failing update). `$1` the server, `$2` the secret. The update locks the
                    // server's cluster FIRST (an uncorrelated InitPlan, `FOR KEY SHARE`): the
                    // audit row's foreign key needs that row and a cluster deletion holds it
                    // while its cascade waits for the server's row (VEZHA-167 QA).
                    db.query_one(
                        "WITH upd AS ( \
                           UPDATE servers SET identity_secret = $2, \
                                              pending_identity_secret = NULL, \
                                              pending_identity_expires_at = NULL \
                             WHERE id = $1 \
                             AND (SELECT id FROM clusters \
                                  WHERE id = (SELECT cluster_id FROM servers WHERE id = $1) \
                                  FOR KEY SHARE) IS NOT NULL \
                           RETURNING id, cluster_id \
                         ), audit AS ( \
                           INSERT INTO audit_log \
                             (id, cluster_id, actor_type, actor_id, action, resource_type, \
                              resource_id, metadata) \
                           SELECT gen_random_uuid(), upd.cluster_id, 'Agent', upd.id, \
                                  'AgentCertMint', 'Server', upd.id, \
                                  jsonb_build_object('serverId', upd.id::text, \
                                                     'clusterId', upd.cluster_id::text) \
                           FROM upd \
                           RETURNING id \
                         ) \
                         SELECT count(*)::bigint AS written FROM audit",
                        &[&server_id, &(&identity_secret[..])],
                    )
                    .await
                    .map(|_| ())
                    .map_err(|err| {
                        error!(%server_id, error = %crate::error_chain(&err), "persist identity secret");
                        fixed(Code::Internal, "[0x000C0012] persist identity secret")
                    })
                })
                .await
                .map_err(|err| (err, TokenFate::Restored))?;
            let identity_secret_hex = identity_secret
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();

            Ok::<_, (Status, TokenFate)>(grpc::MintCertResponse {
                client_cert_pem: minted.cert_pem.into_bytes(),
                client_key_pem: minted.key_pem.into_bytes(),
                ca_chain_pem: ca.cert_pem.clone().into_bytes(),
                not_before: Some(prost_types::Timestamp {
                    seconds: minted.not_before.unix_timestamp(),
                    nanos: minted.not_before.nanosecond() as i32,
                }),
                not_after: Some(prost_types::Timestamp {
                    seconds: minted.not_after.unix_timestamp(),
                    nanos: minted.not_after.nanosecond() as i32,
                }),
                serial: minted.serial_hex,
                identity_secret_hex,
                identity_secret_pending: false,
                identity_pending_expires_at: None,
            })
        }
        .await;

        match minted {
            Ok(response) => {
                taken.spent();
                Ok(Response::new(response))
            }
            Err((status, TokenFate::Spent)) => {
                taken.spent();
                Err(status)
            }
            Err((status, TokenFate::Restored)) => {
                taken.give_back().await;
                Err(status)
            }
        }
    }

    async fn acknowledge_identity_rotation(
        &self,
        request: Request<grpc::AcknowledgeIdentityRotationRequest>,
    ) -> Result<Response<grpc::AcknowledgeIdentityRotationResponse>, Status> {
        let peer = self.peer_key(&request);
        let payload = request.into_inner();
        self.state
            .within_db_bound(identity_rotation::acknowledge(
                &self.state,
                &payload,
                peer.as_deref(),
            ))
            .await
            .map(Response::new)
    }
}

impl EnrollmentGrpcService {
    /// The renewal mint (VEZHA-178 / VEZHA-181), see [`identity_rotation`].
    async fn do_renew_mint(
        &self,
        payload: &grpc::MintCertRequest,
        peer: Option<&str>,
        cert_headers: Option<&axum::http::HeaderMap>,
    ) -> Result<Response<grpc::MintCertResponse>, Status> {
        self.state
            .within_db_bound(identity_rotation::renew(
                &self.state,
                payload,
                peer,
                cert_headers,
            ))
            .await
            .map(Response::new)
    }
}

#[derive(Clone)]
struct AgentControlGrpcService {
    state: Arc<GrpcRuntimeState>,
}

pub(super) type AgentStreamResponse =
    Pin<Box<dyn Stream<Item = Result<grpc::ServerToAgent, Status>> + Send + 'static>>;

#[tonic::async_trait]
impl grpc::agent_control_server::AgentControl for AgentControlGrpcService {
    type AgentStreamStream = AgentStreamResponse;

    async fn agent_stream(
        &self,
        request: Request<tonic::Streaming<grpc::AgentToServer>>,
    ) -> Result<Response<Self::AgentStreamStream>, Status> {
        // VEZHA-161: the address this hello comes from is the TCP peer, or, when the peer is one
        // of the trusted proxies (`TRUSTED_PROXY_CIDRS`), the right-most `x-forwarded-for` entry
        // that is not a trusted proxy (`client_ip.rs`). The agent's own `agent_public_ip` is never
        // part of it: a client does not get to say where it is when that decides an access
        // question. `None` when no address can be had; the geo check then refuses (when blocks
        // are configured), it does not guess.
        let client_ip = self.state.trusted_proxies.client_address(
            &request.metadata().clone().into_headers(),
            request.remote_addr().map(|a| a.ip()),
        );
        // VEZHA-170: the slot of this stream in the per-peer limits (`ingress_guard.rs`). The
        // permit is the stream's life: every way out of this handler (the `?`s, a handler dropped
        // by tonic) releases it, and the two paths that outlive the handler (the registered
        // stream's task, the linger of a rejected one) take it with them.
        let ingress = self.state.ingress_guard.clone();
        // VEZHA-177: only in `observe` / `enforce` is the forwarded certificate looked at
        let cert_headers = self.state.client_cert_headers(request.metadata());
        let peer_key = ingress.peer_key(request.metadata(), request.remote_addr());
        let mut permit = ingress
            .admit(peer_key.clone())
            .map_err(|refusal| refusal.status())?;
        let mut inbound = request.into_inner();
        // Outbound channel: server → agent. Carries EVERYTHING the backend
        // sends to a given agent — Commands (Start/StopTerminal,
        // Start/StopVnc, container actions), TerminalData (every
        // keystroke), VncData (every mouse/keyboard event), ConfigUpdate,
        // PolicyUpdate, and the periodic NATS-relay ferry traffic.
        //
        // The original size was 8. Any user activity pushed it close to
        // saturation, and once full, `send_payload`'s
        // `tx.send(Ok(msg)).await` blocks the calling task. The blocked
        // task is often the same one servicing h2 PINGs from this stream
        // (tonic multiplexes on a tokio runtime); a stalled task means
        // PINGs aren't ack'd within the agent's `keep_alive_timeout(10s)`,
        // which kills the gRPC stream from the agent side and forces a
        // reconnect.
        //
        // Symptom on the user side: a working terminal/VNC session
        // suddenly disconnects, and subsequent reconnect attempts hit
        // `is_online() == false` (agent isn't fully re-registered yet),
        // so the WS socket closes immediately and the FE shows
        // "[disconnected, reconnecting in Ns…]" repeatedly. This is the
        // recurring ~30-60 s terminal-disconnect issue tracked since
        // v1.11.x — the fix matches the buffer ladder used elsewhere
        // (agent outbound mpsc 2048, backend tunnel 2048).
        let (tx, rx) = mpsc::channel(2048);
        // The hello is waited for at most `hello_timeout` (VEZHA-170): a stream that says
        // nothing is ended with a status instead of being held for ever. The deadline is ONE
        // instant for the whole of the handshake (the whole first message, however slowly its
        // bytes come, and the admission below), so a client that dribbles the hello byte by byte
        // or a database that does not answer cannot hold the slot for longer.
        let deadline = tokio::time::Instant::now() + ingress.limits().hello_timeout;
        let first = match tokio::time::timeout_at(deadline, read_first_message(&mut inbound)).await
        {
            Ok(first) => first?,
            Err(_) => {
                ingress.note_hello_timeout(peer_key.as_deref());
                return Err(fixed(
                    Code::DeadlineExceeded,
                    "[0x000C0013] no hello received in time",
                ));
            }
        };
        let Some(first_message) = first else {
            return Ok(wrap_stream(rx));
        };
        let hello = extract_hello(first_message)?;
        // The admission (a pooled connection and the queries behind the hello) is under the same
        // deadline: a database that does not answer ends the stream with the deadline status
        // instead of holding an unauthenticated slot. Dropping the admission mid-way changes
        // nothing in this process (it only reads and best-effort updates `servers.last_seen_at`).
        let admission = async {
            let db = self.state.db().await?;
            resolve_admission(
                &db,
                &hello,
                client_ip,
                self.state.geoip_reader.as_deref(),
                &self.state.hello_replay,
                self.state.mcp_store(),
                &**self.state.agent_runtime(),
                cert_headers.as_ref().map(|headers| (&*self.state, headers)),
            )
            .await
        };
        let (server_id, admitted) = match tokio::time::timeout_at(deadline, admission).await {
            Ok(admission) => admission?,
            Err(_) => {
                ingress.note_hello_timeout(peer_key.as_deref());
                return Err(fixed(
                    Code::DeadlineExceeded,
                    "[0x000C0013] hello not admitted in time",
                ));
            }
        };
        if let Some(sid) = server_id {
            // Admitted: the stream now counts against the peer's total, not its unauthenticated
            // streams. An agent reconnecting after a drop the server has not noticed yet (its old
            // stream is still registered) replaces that stream below, which frees a slot, so it is
            // let through whatever the count (`ingress_guard.rs`).
            let replaces_live = self.state.agent_hub.is_online(sid).await;
            permit
                .authenticate(replaces_live)
                .map_err(|refusal| refusal.status())?;
        }
        // VEZHA-160: the ingest mode this stream is TOLD in the Welcome is the one the hub enforces
        // (`IngestGate`); the policy refresh moves it with every PolicyUpdate it sends.
        let ingest_gate = Arc::new(IngestGate::from_policy(
            admitted.ingest_mode,
            &admitted.ignore_reasons,
        ));
        send_welcome(&tx, admitted).await?;
        if let Some(sid) = server_id {
            let hub = self.state.agent_hub.clone();
            let agent_runtime = self.state.agent_runtime().clone();
            let db_call_limit = self.state.db_call_limit;
            let geo = self.state.geoip_reader.clone();
            let cache = self.state.cache.clone();
            let nats = self.state.nats_client.clone();
            // The registration is made INSIDE the task that owns the stream's whole life, and the
            // handler only waits for it (VEZHA-175 TL review). tonic drops this handler future when
            // the client resets the call; a `register` made by a future that was dropped after the
            // map insert left a registration with a dead channel (the server showed online and
            // every command failed) until the agent registered again. Now the task always runs to
            // its cleanup, and a reset call just ends the stream it reads.
            let (registered_tx, registered_rx) = oneshot::channel::<()>();
            tokio::spawn(async move {
                let registration = hub.register_relaying(sid, tx.clone(), &nats).await;
                let generation = registration.generation;
                // From here the registration is cleaned up even when this task panics or is
                // dropped (VEZHA-200); the normal end below runs it explicitly. The guard also
                // unbinds the ingest gate and gives the stream's slot back, last, as the end
                // always did.
                let cleanup =
                    StreamCleanup::new(hub.clone(), nats.clone(), sid, generation, permit);
                // (VEZHA-160: before the first frame is read, so none is judged by an older mode)
                hub.bind_ingest_gate(sid, generation, ingest_gate.clone());
                // ends this stream's read loop when a newer stream evicts it (VEZHA-175) or when
                // a send to it found its channel full for the whole bound (VEZHA-200)
                let evicted = registration.cancel;
                // the policy refresh ends the stream through the same token when the owner is out
                let owner_out = evicted.clone();
                // Ensure a long-lived NATS relay exists for this server
                // (survives agent reconnects)
                hub.ensure_nats_relay(sid, nats.clone()).await;
                // (an error: the handler was dropped; the stream is read and cleaned up regardless)
                let _ = registered_tx.send(());
                let policy_tx = tx.clone();
                let policy_runtime = agent_runtime.clone();
                let policy_hub = hub.clone();
                let policy_db_limit = db_call_limit;
                let cancel = tokio_util::sync::CancellationToken::new();
                let cancel_clone = cancel.clone();
                // the policy loop ends with this task even when it unwinds (VEZHA-200)
                let _policy_stop = cancel.clone().drop_guard();
                let policy_gate = ingest_gate.clone();
                let policy_task = tokio::spawn(async move {
                    run_policy_loop(
                        &*policy_runtime,
                        &policy_hub,
                        sid,
                        generation,
                        client_ip,
                        geo.as_deref(),
                        &policy_tx,
                        cancel_clone,
                        owner_out,
                        policy_db_limit,
                        &policy_gate,
                    )
                    .await;
                });
                let nats_for_loop = nats.clone();
                run_agent_loop(
                    &hub,
                    sid,
                    generation,
                    evicted,
                    inbound,
                    tx,
                    cache,
                    nats_for_loop,
                    agent_runtime,
                )
                .await;
                cancel.cancel();
                let _ = policy_task.await;
                // Don't deregister the NATS relay — it survives reconnects.
                // Remove the registration and sample of THIS stream only: when the
                // agent has already reconnected (a newer stream replaced this one
                // in the hub, and evicted it: its loop above ended because of that) the
                // newer registration stays (VEZHA-153, VEZHA-175).
                cleanup.run().await;
            });
            // answer only once the agent is registered (as before: the welcome and the first
            // commands then find a routable server)
            registered_rx
                .await
                .map_err(|_| fixed(Code::Internal, "agent registration did not complete"))?;
        } else {
            // a rejected hello: the reason is already queued; the stream is closed after the
            // bounded linger, not held open (VEZHA-170)
            close_rejected_stream(tx, inbound, permit, ingress);
        }
        Ok(wrap_stream(rx))
    }
}

#[cfg(test)]
mod qa_g1f_target_tests;
