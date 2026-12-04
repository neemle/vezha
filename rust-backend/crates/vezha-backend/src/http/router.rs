// VEZHA-37: build_router (slice H2).

use crate::mcp::admin::{
    create_mcp_token, get_server_mcp, list_mcp_tokens, probe_server_mcp, put_server_mcp,
    revoke_all_mcp_tokens, revoke_mcp_token,
};
use crate::*;

/// Assembles the business-api router: the route table, the SPA fallback, the
/// optional swagger routes, the CSRF guard layer and the application state.
///
/// Split out of `run_business_api` so the router can be built without the
/// startup side effects (embedded gRPC, Keycloak sync, socket bind) - first
/// in tests (VEZHA-40). The body is the original assembly moved verbatim:
/// route and layer ORDER is behaviour in axum, and `route_inventory_tests`
/// guards it.
pub(crate) fn build_router(state: Arc<AppState>, expose_swagger: bool) -> Router {
    let mut app = Router::new()
        .route("/healthz", get(healthz))
        .route("/api/health", get(health))
        .route("/api/downloads/{filename}", get(serve_agent_download))
        .route("/metrics", get(serve_metrics))
        .route("/api/auth/register", post(register))
        .route("/api/auth/login", post(login))
        .route("/api/auth/refresh", post(refresh))
        .route("/api/auth/refresh-cookie", post(refresh_cookie))
        .route("/api/auth/oidc-exchange", post(oidc_exchange))
        .route("/api/auth/logout", post(logout))
        .route("/api/auth/me", get(auth_me))
        .route("/api/auth/oidc-config", get(oidc_config))
        .route("/api/clusters", post(create_cluster).get(list_clusters))
        .route(
            "/api/clusters/{cluster_id}",
            get(get_cluster).put(update_cluster).delete(delete_cluster),
        )
        .route(
            "/api/clusters/{cluster_id}/my-role",
            get(get_cluster_my_role),
        )
        .route(
            "/api/clusters/{cluster_id}/members",
            get(list_cluster_members).post(add_cluster_member),
        )
        .route(
            "/api/clusters/{cluster_id}/members/{user_id}",
            put(update_member_role).delete(remove_cluster_member),
        )
        .route(
            "/api/clusters/{cluster_id}/invitations",
            get(list_cluster_invitations),
        )
        .route(
            "/api/clusters/{cluster_id}/invitations/{invitation_id}",
            put(update_cluster_invitation).delete(cancel_cluster_invitation),
        )
        // -- Servers (nested under clusters) --
        .route(
            "/api/clusters/{cluster_id}/servers",
            get(list_servers_by_cluster),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}",
            get(get_server).put(update_server).delete(delete_server),
        )
        .route("/api/clusters/{cluster_id}/servers/{server_id}/pause", put(pause_server))
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/upgrade",
            post(upgrade_agent),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/generate-otp",
            post(generate_join_otp),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/reconnect-otp",
            post(generate_reconnect_otp),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/license-assignments",
            get(list_server_license_assignments)
                .post(assign_license_to_server),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/license-log",
            get(get_server_license_log),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/metrics-range",
            get(get_metrics_range),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/historical-metrics",
            get(get_historical_metrics),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/historical-metrics-stream",
            get(stream_historical_metrics),
        )
        // -- Alert rules (nested under clusters, except user-scoped list) --
        .route("/api/alert-rules", get(list_my_alert_rules))
        .route(
            "/api/clusters/{cluster_id}/alert-rules",
            post(create_alert_rule).get(list_alert_rules_by_cluster),
        )
        .route(
            "/api/clusters/{cluster_id}/alert-rules/{rule_id}",
            put(update_alert_rule).delete(delete_alert_rule),
        )
        // -- Alert rule groups (nested under clusters) --
        .route(
            "/api/clusters/{cluster_id}/alert-rule-groups",
            post(create_alert_rule_group).get(list_alert_rule_groups),
        )
        .route(
            "/api/clusters/{cluster_id}/alert-rule-groups/{group_id}",
            get(get_alert_rule_group)
                .put(update_alert_rule_group)
                .delete(delete_alert_rule_group),
        )
        // -- Process favorites (nested under clusters) --
        .route(
            "/api/clusters/{cluster_id}/process-favorites",
            post(create_process_favorite).get(list_process_favorites),
        )
        .route(
            "/api/clusters/{cluster_id}/process-favorites/{favorite_id}",
            delete(delete_process_favorite),
        )
        // -- Incidents (nested under clusters) --
        .route(
            "/api/clusters/{cluster_id}/incidents",
            get(list_incidents_by_cluster),
        )
        .route("/api/clusters/{cluster_id}/incidents/{incident_id}", get(get_incident))
        .route(
            "/api/clusters/{cluster_id}/incidents/{incident_id}/acknowledge",
            post(acknowledge_incident),
        )
        .route("/api/clusters/{cluster_id}/stats", get(get_cluster_stats))
        .route(
            "/api/clusters/{cluster_id}/incidents/{incident_id}/events",
            get(get_incident_events),
        )
        .route(
            "/api/clusters/{cluster_id}/incidents/{incident_id}/metrics",
            get(get_incident_metric_snapshots),
        )
        .route(
            "/api/notifications/channels",
            post(create_notification_channel).get(list_notification_channels),
        )
        .route(
            "/api/notifications/channels/{channel_id}",
            delete(delete_notification_channel),
        )
        .route(
            "/api/notifications/channels/{channel_id}/display-name",
            put(update_channel_display_name),
        )
        .route(
            "/api/notifications/telegram/link",
            post(create_telegram_link),
        )
        .route(
            "/api/notifications/channels/{channel_id}/send-otp",
            post(send_channel_otp),
        )
        .route(
            "/api/notifications/channels/{channel_id}/verify-otp",
            post(verify_channel_otp),
        )
        // -- Notification channels of a cluster (VEZHA-208 S7b-2; the legacy per-user channels are the routes above) --
        .route(
            "/api/clusters/{cluster_id}/notification-channels",
            post(create_cluster_notification_channel).get(list_cluster_notification_channels),
        )
        .route(
            "/api/clusters/{cluster_id}/notification-channels/{channel_id}",
            get(get_cluster_notification_channel)
                .put(update_cluster_notification_channel)
                .delete(delete_cluster_notification_channel),
        )
        .route(
            "/api/clusters/{cluster_id}/notification-channels/{channel_id}/test",
            post(test_cluster_notification_channel),
        )
        .route(
            "/api/clusters/{cluster_id}/notification-channels/{channel_id}/deliveries",
            get(list_cluster_notification_channel_deliveries),
        )
        // VEZHA-208 S7d-1: the cluster-wide delivery history and the catalog of the kinds (the same gate as the family)
        .route(
            "/api/clusters/{cluster_id}/notification-deliveries",
            get(list_cluster_notification_deliveries),
        )
        .route(
            "/api/clusters/{cluster_id}/notification-channel-kinds",
            get(get_cluster_notification_channel_kinds),
        )
        .route("/api/clusters/{cluster_id}/audit", get(get_audit_by_cluster))
        .route("/api/platform-admin/users", get(list_admin_users))
        .route("/api/platform-admin/clusters", get(list_admin_clusters))
        .route("/api/platform-admin/servers", get(list_admin_servers))
        .route("/api/platform-admin/customers", get(list_admin_customers))
        .route("/api/platform-admin/dashboard", get(stream_admin_dashboard))
        .route(
            "/api/platform-admin/customers/{customer_id}/licenses",
            get(list_customer_licenses),
        )
        .route(
            "/api/platform-admin/customers/{customer_id}/block",
            post(admin_block_customer),
        )
        .route(
            "/api/platform-admin/customers/{customer_id}/unblock",
            post(admin_unblock_customer),
        )
        .route(
            "/api/platform-admin/customers/{customer_id}",
            delete(admin_delete_customer),
        )
        .route(
            "/api/platform-admin/geo-blocks/user/{user_id}",
            get(get_geo_blocks_by_user),
        )
        .route(
            "/api/platform-admin/geo-blocks/by-user",
            post(create_geo_block_by_user),
        )
        .route(
            "/api/platform-admin/geo-blocks/{geo_block_id}",
            delete(delete_geo_block),
        )
        .route(
            "/api/platform-admin/global-geo-blocks",
            get(list_global_geo_blocks).post(create_global_geo_block),
        )
        .route(
            "/api/platform-admin/global-geo-blocks/{id}",
            delete(delete_global_geo_block),
        )
        .route(
            "/api/platform-admin/licenses",
            post(create_license),
        )
        .route(
            "/api/platform-admin/licenses/{license_id}/pause",
            put(pause_license),
        )
        .route(
            "/api/platform-admin/licenses/{license_id}/unpause",
            put(unpause_license),
        )
        .route(
            "/api/platform-admin/licenses/{license_id}",
            delete(delete_license),
        )
        .route(
            "/api/platform-admin/servers/{server_id}/issue-license",
            post(issue_license_to_server),
        )
        .route(
            "/api/platform-admin/servers/{server_id}/block",
            put(admin_block_server),
        )
        .route(
            "/api/platform-admin/servers/{server_id}/unblock",
            put(admin_unblock_server),
        )
        .route(
            "/api/platform-admin/servers/{server_id}/ip-stick-mode",
            put(admin_set_ip_stick_mode),
        )
        .route(
            "/api/platform-admin/servers/{server_id}/license-assignments",
            get(admin_list_server_license_assignments),
        )
        .route(
            "/api/platform-admin/licenses/{license_id}/cancel",
            put(cancel_license),
        )
        .route(
            "/api/platform-admin/users/{user_id}/license",
            put(update_user_license),
        )
        .route(
            "/api/platform-admin/users/{user_id}/pause",
            put(update_user_pause),
        )
        .route(
            "/api/platform-admin/users/{user_id}/ip-policy",
            put(update_user_ip_policy),
        )
        .route(
            "/api/platform-admin/users/{user_id}/role",
            put(update_user_role),
        )
        .route(
            "/api/platform-admin/servers/disk-usage",
            get(admin_server_disk_usage),
        )
        .route(
            "/api/platform-admin/servers/{server_id}/clear-metrics",
            post(admin_clear_server_metrics),
        )
        .route(
            "/api/platform-admin/vacuum-metrics",
            post(admin_vacuum_metrics),
        )
        .route(
            "/api/prometheus/user/{user_id}",
            get(get_prometheus_user_metrics),
        )
        .route(
            "/api/prometheus/server/{server_id}",
            get(get_prometheus_server_metrics),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/live-telemetry",
            get(stream_live_telemetry),
        )
        .route("/api/clusters/{cluster_id}/servers/{server_id}/services", get(list_services))
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/services/{service_name}/{action}",
            post(control_service),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/docker/containers",
            get(list_containers),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/docker/containers/{container_id}/{action}",
            post(control_container),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/docker/containers/{container_id}/logs",
            get(get_container_logs),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/docker/containers/{container_id}/exec",
            get(ws_docker_exec),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/docker/images/prune",
            post(prune_docker_images),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/web-stats/forensic-report",
            post(forensic_start),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/web-stats/forensic-report/{report_id}",
            get(forensic_status).delete(forensic_delete),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/web-stats/forensic-report/{report_id}/chunk",
            get(forensic_fetch),
        )
        // Directory integrity (Total plan, multi-watch)
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches",
            get(integrity_watch_list).post(integrity_watch_create),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/{watch_id}",
            get(integrity_watch_get)
                .put(integrity_watch_update)
                .delete(integrity_watch_delete),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/{watch_id}/reset-baseline",
            post(integrity_reset_baseline),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/{watch_id}/snapshots",
            get(integrity_snapshot_list),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/{watch_id}/snapshots/run-now",
            post(integrity_snapshot_run_now),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/{watch_id}/diff",
            post(integrity_diff_start),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/{watch_id}/diff/{report_id}",
            get(integrity_diff_status).delete(integrity_diff_delete),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/{watch_id}/diff/{report_id}/chunk",
            get(integrity_diff_fetch),
        )
        .route("/api/clusters/{cluster_id}/servers/{server_id}/terminal", get(ws_terminal))
        .route("/api/clusters/{cluster_id}/servers/{server_id}/vnc", get(ws_vnc))
        // -- MCP access to managed servers (VEZHA-25 A3: stubs; A4 fills the admin ones, A5 `/mcp`) --
        .route(
            "/api/clusters/{cluster_id}/mcp/tokens",
            post(create_mcp_token).get(list_mcp_tokens),
        )
        .route(
            "/api/clusters/{cluster_id}/mcp/tokens/{token_id}",
            delete(revoke_mcp_token),
        )
        .route(
            "/api/clusters/{cluster_id}/mcp/revoke-all",
            post(revoke_all_mcp_tokens),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/mcp",
            get(get_server_mcp).put(put_server_mcp),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/mcp/probe",
            get(probe_server_mcp),
        )
        .route("/mcp", any(mcp_endpoint))
        .fallback(spa_fallback);

    if expose_swagger {
        app = app
            .route("/swagger", get(swagger_ui))
            .route("/swagger/", get(swagger_ui))
            .route("/swagger/index.html", get(swagger_ui))
            .route("/swagger/v1/swagger.json", get(swagger_spec));
    }

    // CSRF guard layered globally — it self-bypasses on safe methods,
    // bearer-auth requests, and the auth-flow exempt list.
    //
    // The client-address layer is the OUTERMOST one: it runs before everything else and
    // is the only place that decides which address a request is attributed to (VEZHA-209).
    //
    // VEZHA-94: the innermost layer answers an extractor's refusal (a text/plain 400 / 422 for a
    // body or query that does not fit) with the route's own 401 when the caller has no valid
    // credential, so that nothing about the shape of the API is told before authentication.
    let client_ip_policy = state.client_ip.clone();
    //
    // VEZHA-64 (6): the layer right outside it gives what is left of a framework rejection (an
    // authenticated caller's 400 / 415 / 422) the JSON `{code, error}` envelope.
    //
    // VEZHA-22 (G): the limit on state-changing requests (`abuse_limits::state_change_layer`) sits
    // OUTSIDE `auth_first` and the envelope layer and INSIDE the CSRF guard: its scope covers the
    // handler's authentication and the second one `auth_first` makes for a request an extractor
    // refused (charged once per request, so a malformed body is no free request), and a request
    // the CSRF guard refused is not counted.
    app.layer(axum::middleware::from_fn_with_state(
        state.clone(),
        auth_first::authenticate_before_extractor_errors,
    ))
    .layer(axum::middleware::from_fn(
        auth_first::envelope_extractor_refusals,
    ))
    .layer(axum::middleware::from_fn_with_state(
        state.clone(),
        abuse_limits::state_change_layer,
    ))
    .layer(axum::middleware::from_fn(csrf_guard))
    .layer(axum::middleware::from_fn_with_state(
        client_ip_policy,
        client_ip::stamp_client_ip,
    ))
    .with_state(state)
}
