//! VEZHA-29 S-RAW-2 QA, plain tier: GENERATED once, by a script of the QA session that is not kept, from the foreign keys of
//! the baseline schema (`pg_constraint`, 39 edges, all single-column) and from the declared tables; edit it by hand when a
//! foreign key or a table is added (one line per join). A join of every foreign-key pair of the business schema (the joins the later slices write: `child
//! INNER/LEFT JOIN parent ON child.fk = parent.id`) and of EVERY pair of the 40 declared tables (the claim of
//! `allow_tables_to_appear_in_same_query!`) must build; a table that falls out of the macro, a column declared with another
//! type than the one it references, or a renamed key is a compile error here. Compile-only: nothing is run.

// The functions are one line each and are never called: `rustfmt::skip` keeps the generated text as it is.
#[rustfmt::skip]
#[allow(dead_code)]
mod generated {
use diesel::prelude::*;
use diesel::sql_types::Bool;
use vezha_adapter_postgres::catalog;
use vezha_adapter_postgres::schema::*;

// ---- the foreign keys of the baseline schema (39 edges): child.fk = parent.pk, inner and left ----
fn fk_0_refresh_tokens_user_id() {
    let _ = refresh_tokens::table.inner_join(app_users::table.on(refresh_tokens::user_id.eq(app_users::id))).select((refresh_tokens::user_id, app_users::id));
    let _ = refresh_tokens::table.left_join(app_users::table.on(refresh_tokens::user_id.eq(app_users::id))).select((refresh_tokens::user_id, app_users::id.nullable()));
}
fn fk_1_clusters_owner_id() {
    let _ = clusters::table.inner_join(app_users::table.on(clusters::owner_id.eq(app_users::id))).select((clusters::owner_id, app_users::id));
    let _ = clusters::table.left_join(app_users::table.on(clusters::owner_id.eq(app_users::id))).select((clusters::owner_id, app_users::id.nullable()));
}
fn fk_2_cluster_members_cluster_id() {
    let _ = cluster_members::table.inner_join(clusters::table.on(cluster_members::cluster_id.eq(clusters::id))).select((cluster_members::cluster_id, clusters::id));
    let _ = cluster_members::table.left_join(clusters::table.on(cluster_members::cluster_id.eq(clusters::id))).select((cluster_members::cluster_id, clusters::id.nullable()));
}
fn fk_3_cluster_members_user_id() {
    let _ = cluster_members::table.inner_join(app_users::table.on(cluster_members::user_id.eq(app_users::id))).select((cluster_members::user_id, app_users::id));
    let _ = cluster_members::table.left_join(app_users::table.on(cluster_members::user_id.eq(app_users::id))).select((cluster_members::user_id, app_users::id.nullable()));
}
fn fk_4_servers_cluster_id() {
    let _ = servers::table.inner_join(clusters::table.on(servers::cluster_id.eq(clusters::id))).select((servers::cluster_id, clusters::id));
    let _ = servers::table.left_join(clusters::table.on(servers::cluster_id.eq(clusters::id))).select((servers::cluster_id, clusters::id.nullable()));
}
fn fk_5_cluster_join_otps_cluster_id() {
    let _ = cluster_join_otps::table.inner_join(clusters::table.on(cluster_join_otps::cluster_id.eq(clusters::id))).select((cluster_join_otps::cluster_id, clusters::id));
    let _ = cluster_join_otps::table.left_join(clusters::table.on(cluster_join_otps::cluster_id.eq(clusters::id))).select((cluster_join_otps::cluster_id, clusters::id.nullable()));
}
fn fk_6_server_reconnect_otps_server_id() {
    let _ = server_reconnect_otps::table.inner_join(servers::table.on(server_reconnect_otps::server_id.eq(servers::id))).select((server_reconnect_otps::server_id, servers::id));
    let _ = server_reconnect_otps::table.left_join(servers::table.on(server_reconnect_otps::server_id.eq(servers::id))).select((server_reconnect_otps::server_id, servers::id.nullable()));
}
fn fk_7_bootstrap_tokens_server_id() {
    let _ = bootstrap_tokens::table.inner_join(servers::table.on(bootstrap_tokens::server_id.eq(servers::id))).select((bootstrap_tokens::server_id, servers::id));
    let _ = bootstrap_tokens::table.left_join(servers::table.on(bootstrap_tokens::server_id.eq(servers::id))).select((bootstrap_tokens::server_id, servers::id.nullable()));
}
fn fk_8_alert_rules_cluster_id() {
    let _ = alert_rules::table.inner_join(clusters::table.on(alert_rules::cluster_id.eq(clusters::id))).select((alert_rules::cluster_id, clusters::id));
    let _ = alert_rules::table.left_join(clusters::table.on(alert_rules::cluster_id.eq(clusters::id))).select((alert_rules::cluster_id, clusters::id.nullable()));
}
fn fk_9_alert_rules_user_id() {
    let _ = alert_rules::table.inner_join(app_users::table.on(alert_rules::user_id.eq(app_users::id))).select((alert_rules::user_id, app_users::id));
    let _ = alert_rules::table.left_join(app_users::table.on(alert_rules::user_id.eq(app_users::id))).select((alert_rules::user_id, app_users::id.nullable()));
}
fn fk_10_incidents_cluster_id() {
    let _ = incidents::table.inner_join(clusters::table.on(incidents::cluster_id.eq(clusters::id))).select((incidents::cluster_id, clusters::id));
    let _ = incidents::table.left_join(clusters::table.on(incidents::cluster_id.eq(clusters::id))).select((incidents::cluster_id, clusters::id.nullable()));
}
fn fk_11_notification_channels_cluster_id() {
    let _ = notification_channels::table.inner_join(clusters::table.on(notification_channels::cluster_id.eq(clusters::id.nullable()))).select((notification_channels::cluster_id, clusters::id));
    let _ = notification_channels::table.left_join(clusters::table.on(notification_channels::cluster_id.eq(clusters::id.nullable()))).select((notification_channels::cluster_id, clusters::id.nullable()));
}
fn fk_12_notification_channels_created_by() {
    let _ = notification_channels::table.inner_join(app_users::table.on(notification_channels::created_by.eq(app_users::id.nullable()))).select((notification_channels::created_by, app_users::id));
    let _ = notification_channels::table.left_join(app_users::table.on(notification_channels::created_by.eq(app_users::id.nullable()))).select((notification_channels::created_by, app_users::id.nullable()));
}
fn fk_13_notification_channels_updated_by() {
    let _ = notification_channels::table.inner_join(app_users::table.on(notification_channels::updated_by.eq(app_users::id.nullable()))).select((notification_channels::updated_by, app_users::id));
    let _ = notification_channels::table.left_join(app_users::table.on(notification_channels::updated_by.eq(app_users::id.nullable()))).select((notification_channels::updated_by, app_users::id.nullable()));
}
fn fk_14_notification_channels_user_id() {
    let _ = notification_channels::table.inner_join(app_users::table.on(notification_channels::user_id.eq(app_users::id.nullable()))).select((notification_channels::user_id, app_users::id));
    let _ = notification_channels::table.left_join(app_users::table.on(notification_channels::user_id.eq(app_users::id.nullable()))).select((notification_channels::user_id, app_users::id.nullable()));
}
fn fk_15_geo_blocks_customer_id() {
    let _ = geo_blocks::table.inner_join(app_users::table.on(geo_blocks::customer_id.eq(app_users::id))).select((geo_blocks::customer_id, app_users::id));
    let _ = geo_blocks::table.left_join(app_users::table.on(geo_blocks::customer_id.eq(app_users::id))).select((geo_blocks::customer_id, app_users::id.nullable()));
}
fn fk_16_notification_policy_clusters_cluster_id() {
    let _ = notification_policy_clusters::table.inner_join(clusters::table.on(notification_policy_clusters::cluster_id.eq(clusters::id))).select((notification_policy_clusters::cluster_id, clusters::id));
    let _ = notification_policy_clusters::table.left_join(clusters::table.on(notification_policy_clusters::cluster_id.eq(clusters::id))).select((notification_policy_clusters::cluster_id, clusters::id.nullable()));
}
fn fk_17_notification_policy_rows_cluster_id() {
    let _ = notification_policy_rows::table.inner_join(clusters::table.on(notification_policy_rows::cluster_id.eq(clusters::id))).select((notification_policy_rows::cluster_id, clusters::id));
    let _ = notification_policy_rows::table.left_join(clusters::table.on(notification_policy_rows::cluster_id.eq(clusters::id))).select((notification_policy_rows::cluster_id, clusters::id.nullable()));
}
fn fk_18_notification_policy_outbox_cluster_id() {
    let _ = notification_policy_outbox::table.inner_join(clusters::table.on(notification_policy_outbox::cluster_id.eq(clusters::id))).select((notification_policy_outbox::cluster_id, clusters::id));
    let _ = notification_policy_outbox::table.left_join(clusters::table.on(notification_policy_outbox::cluster_id.eq(clusters::id))).select((notification_policy_outbox::cluster_id, clusters::id.nullable()));
}
fn fk_19_notification_policy_log_cluster_id() {
    let _ = notification_policy_log::table.inner_join(clusters::table.on(notification_policy_log::cluster_id.eq(clusters::id))).select((notification_policy_log::cluster_id, clusters::id));
    let _ = notification_policy_log::table.left_join(clusters::table.on(notification_policy_log::cluster_id.eq(clusters::id))).select((notification_policy_log::cluster_id, clusters::id.nullable()));
}
fn fk_20_incident_events_incident_id() {
    let _ = incident_events::table.inner_join(incidents::table.on(incident_events::incident_id.eq(incidents::id))).select((incident_events::incident_id, incidents::id));
    let _ = incident_events::table.left_join(incidents::table.on(incident_events::incident_id.eq(incidents::id))).select((incident_events::incident_id, incidents::id.nullable()));
}
fn fk_21_cluster_invitations_cluster_id() {
    let _ = cluster_invitations::table.inner_join(clusters::table.on(cluster_invitations::cluster_id.eq(clusters::id))).select((cluster_invitations::cluster_id, clusters::id));
    let _ = cluster_invitations::table.left_join(clusters::table.on(cluster_invitations::cluster_id.eq(clusters::id))).select((cluster_invitations::cluster_id, clusters::id.nullable()));
}
fn fk_22_cluster_invitations_invited_by_user_id() {
    let _ = cluster_invitations::table.inner_join(app_users::table.on(cluster_invitations::invited_by_user_id.eq(app_users::id))).select((cluster_invitations::invited_by_user_id, app_users::id));
    let _ = cluster_invitations::table.left_join(app_users::table.on(cluster_invitations::invited_by_user_id.eq(app_users::id))).select((cluster_invitations::invited_by_user_id, app_users::id.nullable()));
}
fn fk_23_alert_rule_groups_cluster_id() {
    let _ = alert_rule_groups::table.inner_join(clusters::table.on(alert_rule_groups::cluster_id.eq(clusters::id))).select((alert_rule_groups::cluster_id, clusters::id));
    let _ = alert_rule_groups::table.left_join(clusters::table.on(alert_rule_groups::cluster_id.eq(clusters::id))).select((alert_rule_groups::cluster_id, clusters::id.nullable()));
}
fn fk_24_alert_rule_groups_user_id() {
    let _ = alert_rule_groups::table.inner_join(app_users::table.on(alert_rule_groups::user_id.eq(app_users::id))).select((alert_rule_groups::user_id, app_users::id));
    let _ = alert_rule_groups::table.left_join(app_users::table.on(alert_rule_groups::user_id.eq(app_users::id))).select((alert_rule_groups::user_id, app_users::id.nullable()));
}
fn fk_25_process_favorites_cluster_id() {
    let _ = process_favorites::table.inner_join(clusters::table.on(process_favorites::cluster_id.eq(clusters::id))).select((process_favorites::cluster_id, clusters::id));
    let _ = process_favorites::table.left_join(clusters::table.on(process_favorites::cluster_id.eq(clusters::id))).select((process_favorites::cluster_id, clusters::id.nullable()));
}
fn fk_26_process_favorites_user_id() {
    let _ = process_favorites::table.inner_join(app_users::table.on(process_favorites::user_id.eq(app_users::id))).select((process_favorites::user_id, app_users::id));
    let _ = process_favorites::table.left_join(app_users::table.on(process_favorites::user_id.eq(app_users::id))).select((process_favorites::user_id, app_users::id.nullable()));
}
fn fk_27_licenses_created_by_user_id() {
    let _ = licenses::table.inner_join(app_users::table.on(licenses::created_by_user_id.eq(app_users::id))).select((licenses::created_by_user_id, app_users::id));
    let _ = licenses::table.left_join(app_users::table.on(licenses::created_by_user_id.eq(app_users::id))).select((licenses::created_by_user_id, app_users::id.nullable()));
}
fn fk_28_licenses_customer_id() {
    let _ = licenses::table.inner_join(app_users::table.on(licenses::customer_id.eq(app_users::id))).select((licenses::customer_id, app_users::id));
    let _ = licenses::table.left_join(app_users::table.on(licenses::customer_id.eq(app_users::id))).select((licenses::customer_id, app_users::id.nullable()));
}
fn fk_29_server_license_assignments_license_id() {
    let _ = server_license_assignments::table.inner_join(licenses::table.on(server_license_assignments::license_id.eq(licenses::id))).select((server_license_assignments::license_id, licenses::id));
    let _ = server_license_assignments::table.left_join(licenses::table.on(server_license_assignments::license_id.eq(licenses::id))).select((server_license_assignments::license_id, licenses::id.nullable()));
}
fn fk_30_server_license_assignments_server_id() {
    let _ = server_license_assignments::table.inner_join(servers::table.on(server_license_assignments::server_id.eq(servers::id))).select((server_license_assignments::server_id, servers::id));
    let _ = server_license_assignments::table.left_join(servers::table.on(server_license_assignments::server_id.eq(servers::id))).select((server_license_assignments::server_id, servers::id.nullable()));
}
fn fk_31_telegram_link_tokens_user_id() {
    let _ = telegram_link_tokens::table.inner_join(app_users::table.on(telegram_link_tokens::user_id.eq(app_users::id))).select((telegram_link_tokens::user_id, app_users::id));
    let _ = telegram_link_tokens::table.left_join(app_users::table.on(telegram_link_tokens::user_id.eq(app_users::id))).select((telegram_link_tokens::user_id, app_users::id.nullable()));
}
fn fk_32_audit_log_cluster_id() {
    let _ = audit_log::table.inner_join(clusters::table.on(audit_log::cluster_id.eq(clusters::id))).select((audit_log::cluster_id, clusters::id));
    let _ = audit_log::table.left_join(clusters::table.on(audit_log::cluster_id.eq(clusters::id))).select((audit_log::cluster_id, clusters::id.nullable()));
}
fn fk_33_incident_metric_snapshots_incident_id() {
    let _ = incident_metric_snapshots::table.inner_join(incidents::table.on(incident_metric_snapshots::incident_id.eq(incidents::id))).select((incident_metric_snapshots::incident_id, incidents::id));
    let _ = incident_metric_snapshots::table.left_join(incidents::table.on(incident_metric_snapshots::incident_id.eq(incidents::id))).select((incident_metric_snapshots::incident_id, incidents::id.nullable()));
}
fn fk_34_mcp_tokens_cluster_id() {
    let _ = mcp_tokens::table.inner_join(clusters::table.on(mcp_tokens::cluster_id.eq(clusters::id))).select((mcp_tokens::cluster_id, clusters::id));
    let _ = mcp_tokens::table.left_join(clusters::table.on(mcp_tokens::cluster_id.eq(clusters::id))).select((mcp_tokens::cluster_id, clusters::id.nullable()));
}
fn fk_35_mcp_tokens_created_by() {
    let _ = mcp_tokens::table.inner_join(app_users::table.on(mcp_tokens::created_by.eq(app_users::id))).select((mcp_tokens::created_by, app_users::id));
    let _ = mcp_tokens::table.left_join(app_users::table.on(mcp_tokens::created_by.eq(app_users::id))).select((mcp_tokens::created_by, app_users::id.nullable()));
}
fn fk_36_mcp_token_grants_server_id() {
    let _ = mcp_token_grants::table.inner_join(servers::table.on(mcp_token_grants::server_id.eq(servers::id))).select((mcp_token_grants::server_id, servers::id));
    let _ = mcp_token_grants::table.left_join(servers::table.on(mcp_token_grants::server_id.eq(servers::id))).select((mcp_token_grants::server_id, servers::id.nullable()));
}
fn fk_37_mcp_token_grants_token_id() {
    let _ = mcp_token_grants::table.inner_join(mcp_tokens::table.on(mcp_token_grants::token_id.eq(mcp_tokens::id))).select((mcp_token_grants::token_id, mcp_tokens::id));
    let _ = mcp_token_grants::table.left_join(mcp_tokens::table.on(mcp_token_grants::token_id.eq(mcp_tokens::id))).select((mcp_token_grants::token_id, mcp_tokens::id.nullable()));
}
fn fk_38_server_mcp_settings_server_id() {
    let _ = server_mcp_settings::table.inner_join(servers::table.on(server_mcp_settings::server_id.eq(servers::id))).select((server_mcp_settings::server_id, servers::id));
    let _ = server_mcp_settings::table.left_join(servers::table.on(server_mcp_settings::server_id.eq(servers::id))).select((server_mcp_settings::server_id, servers::id.nullable()));
}

// ---- every pair of the 40 declared tables: the first column of each, joined ON a constant ----
fn pair_0() { let _ = alert_rule_groups::table.inner_join(alert_rules::table.on(true.into_sql::<Bool>())).select((alert_rule_groups::id, alert_rules::id)); } // alert_rule_groups x alert_rules
fn pair_1() { let _ = alert_rule_groups::table.inner_join(app_users::table.on(true.into_sql::<Bool>())).select((alert_rule_groups::id, app_users::id)); } // alert_rule_groups x app_users
fn pair_2() { let _ = alert_rule_groups::table.inner_join(audit_log::table.on(true.into_sql::<Bool>())).select((alert_rule_groups::id, audit_log::id)); } // alert_rule_groups x audit_log
fn pair_3() { let _ = alert_rule_groups::table.inner_join(bootstrap_tokens::table.on(true.into_sql::<Bool>())).select((alert_rule_groups::id, bootstrap_tokens::token_hash)); } // alert_rule_groups x bootstrap_tokens
fn pair_4() { let _ = alert_rule_groups::table.inner_join(ca_credentials::table.on(true.into_sql::<Bool>())).select((alert_rule_groups::id, ca_credentials::id)); } // alert_rule_groups x ca_credentials
fn pair_5() { let _ = alert_rule_groups::table.inner_join(cluster_invitations::table.on(true.into_sql::<Bool>())).select((alert_rule_groups::id, cluster_invitations::id)); } // alert_rule_groups x cluster_invitations
fn pair_6() { let _ = alert_rule_groups::table.inner_join(cluster_join_otps::table.on(true.into_sql::<Bool>())).select((alert_rule_groups::id, cluster_join_otps::cluster_id)); } // alert_rule_groups x cluster_join_otps
fn pair_7() { let _ = alert_rule_groups::table.inner_join(cluster_members::table.on(true.into_sql::<Bool>())).select((alert_rule_groups::id, cluster_members::cluster_id)); } // alert_rule_groups x cluster_members
fn pair_8() { let _ = alert_rule_groups::table.inner_join(clusters::table.on(true.into_sql::<Bool>())).select((alert_rule_groups::id, clusters::id)); } // alert_rule_groups x clusters
fn pair_9() { let _ = alert_rule_groups::table.inner_join(email_verification_daily_total::table.on(true.into_sql::<Bool>())).select((alert_rule_groups::id, email_verification_daily_total::day_start)); } // alert_rule_groups x email_verification_daily_total
fn pair_10() { let _ = alert_rule_groups::table.inner_join(email_verification_sends::table.on(true.into_sql::<Bool>())).select((alert_rule_groups::id, email_verification_sends::address_hash)); } // alert_rule_groups x email_verification_sends
fn pair_11() { let _ = alert_rule_groups::table.inner_join(email_verification_user_sends::table.on(true.into_sql::<Bool>())).select((alert_rule_groups::id, email_verification_user_sends::user_id)); } // alert_rule_groups x email_verification_user_sends
fn pair_12() { let _ = alert_rule_groups::table.inner_join(geo_blocks::table.on(true.into_sql::<Bool>())).select((alert_rule_groups::id, geo_blocks::id)); } // alert_rule_groups x geo_blocks
fn pair_13() { let _ = alert_rule_groups::table.inner_join(global_geo_blocks::table.on(true.into_sql::<Bool>())).select((alert_rule_groups::id, global_geo_blocks::id)); } // alert_rule_groups x global_geo_blocks
fn pair_14() { let _ = alert_rule_groups::table.inner_join(incident_events::table.on(true.into_sql::<Bool>())).select((alert_rule_groups::id, incident_events::id)); } // alert_rule_groups x incident_events
fn pair_15() { let _ = alert_rule_groups::table.inner_join(incident_metric_snapshots::table.on(true.into_sql::<Bool>())).select((alert_rule_groups::id, incident_metric_snapshots::id)); } // alert_rule_groups x incident_metric_snapshots
fn pair_16() { let _ = alert_rule_groups::table.inner_join(incidents::table.on(true.into_sql::<Bool>())).select((alert_rule_groups::id, incidents::id)); } // alert_rule_groups x incidents
fn pair_17() { let _ = alert_rule_groups::table.inner_join(licenses::table.on(true.into_sql::<Bool>())).select((alert_rule_groups::id, licenses::id)); } // alert_rule_groups x licenses
fn pair_18() { let _ = alert_rule_groups::table.inner_join(mcp_token_grants::table.on(true.into_sql::<Bool>())).select((alert_rule_groups::id, mcp_token_grants::token_id)); } // alert_rule_groups x mcp_token_grants
fn pair_19() { let _ = alert_rule_groups::table.inner_join(mcp_tokens::table.on(true.into_sql::<Bool>())).select((alert_rule_groups::id, mcp_tokens::id)); } // alert_rule_groups x mcp_tokens
fn pair_20() { let _ = alert_rule_groups::table.inner_join(metric_maintenance_state::table.on(true.into_sql::<Bool>())).select((alert_rule_groups::id, metric_maintenance_state::name)); } // alert_rule_groups x metric_maintenance_state
fn pair_21() { let _ = alert_rule_groups::table.inner_join(metric_samples::table.on(true.into_sql::<Bool>())).select((alert_rule_groups::id, metric_samples::server_id)); } // alert_rule_groups x metric_samples
fn pair_22() { let _ = alert_rule_groups::table.inner_join(metric_samples_1m::table.on(true.into_sql::<Bool>())).select((alert_rule_groups::id, metric_samples_1m::bucket)); } // alert_rule_groups x metric_samples_1m
fn pair_23() { let _ = alert_rule_groups::table.inner_join(notification_channels::table.on(true.into_sql::<Bool>())).select((alert_rule_groups::id, notification_channels::id)); } // alert_rule_groups x notification_channels
fn pair_24() { let _ = alert_rule_groups::table.inner_join(notification_dead_letters::table.on(true.into_sql::<Bool>())).select((alert_rule_groups::id, notification_dead_letters::id)); } // alert_rule_groups x notification_dead_letters
fn pair_25() { let _ = alert_rule_groups::table.inner_join(notification_deliveries::table.on(true.into_sql::<Bool>())).select((alert_rule_groups::id, notification_deliveries::id)); } // alert_rule_groups x notification_deliveries
fn pair_26() { let _ = alert_rule_groups::table.inner_join(notification_policy_clusters::table.on(true.into_sql::<Bool>())).select((alert_rule_groups::id, notification_policy_clusters::cluster_id)); } // alert_rule_groups x notification_policy_clusters
fn pair_27() { let _ = alert_rule_groups::table.inner_join(notification_policy_log::table.on(true.into_sql::<Bool>())).select((alert_rule_groups::id, notification_policy_log::id)); } // alert_rule_groups x notification_policy_log
fn pair_28() { let _ = alert_rule_groups::table.inner_join(notification_policy_outbox::table.on(true.into_sql::<Bool>())).select((alert_rule_groups::id, notification_policy_outbox::id)); } // alert_rule_groups x notification_policy_outbox
fn pair_29() { let _ = alert_rule_groups::table.inner_join(notification_policy_rows::table.on(true.into_sql::<Bool>())).select((alert_rule_groups::id, notification_policy_rows::cluster_id)); } // alert_rule_groups x notification_policy_rows
fn pair_30() { let _ = alert_rule_groups::table.inner_join(otps::table.on(true.into_sql::<Bool>())).select((alert_rule_groups::id, otps::otp_type)); } // alert_rule_groups x otps
fn pair_31() { let _ = alert_rule_groups::table.inner_join(process_favorites::table.on(true.into_sql::<Bool>())).select((alert_rule_groups::id, process_favorites::id)); } // alert_rule_groups x process_favorites
fn pair_32() { let _ = alert_rule_groups::table.inner_join(refresh_tokens::table.on(true.into_sql::<Bool>())).select((alert_rule_groups::id, refresh_tokens::token)); } // alert_rule_groups x refresh_tokens
fn pair_33() { let _ = alert_rule_groups::table.inner_join(revoked_agent_certs::table.on(true.into_sql::<Bool>())).select((alert_rule_groups::id, revoked_agent_certs::serial_hex)); } // alert_rule_groups x revoked_agent_certs
fn pair_34() { let _ = alert_rule_groups::table.inner_join(server_license_assignments::table.on(true.into_sql::<Bool>())).select((alert_rule_groups::id, server_license_assignments::id)); } // alert_rule_groups x server_license_assignments
fn pair_35() { let _ = alert_rule_groups::table.inner_join(server_mcp_settings::table.on(true.into_sql::<Bool>())).select((alert_rule_groups::id, server_mcp_settings::server_id)); } // alert_rule_groups x server_mcp_settings
fn pair_36() { let _ = alert_rule_groups::table.inner_join(server_reconnect_otps::table.on(true.into_sql::<Bool>())).select((alert_rule_groups::id, server_reconnect_otps::server_id)); } // alert_rule_groups x server_reconnect_otps
fn pair_37() { let _ = alert_rule_groups::table.inner_join(servers::table.on(true.into_sql::<Bool>())).select((alert_rule_groups::id, servers::id)); } // alert_rule_groups x servers
fn pair_38() { let _ = alert_rule_groups::table.inner_join(telegram_link_tokens::table.on(true.into_sql::<Bool>())).select((alert_rule_groups::id, telegram_link_tokens::id)); } // alert_rule_groups x telegram_link_tokens
fn pair_39() { let _ = alert_rules::table.inner_join(app_users::table.on(true.into_sql::<Bool>())).select((alert_rules::id, app_users::id)); } // alert_rules x app_users
fn pair_40() { let _ = alert_rules::table.inner_join(audit_log::table.on(true.into_sql::<Bool>())).select((alert_rules::id, audit_log::id)); } // alert_rules x audit_log
fn pair_41() { let _ = alert_rules::table.inner_join(bootstrap_tokens::table.on(true.into_sql::<Bool>())).select((alert_rules::id, bootstrap_tokens::token_hash)); } // alert_rules x bootstrap_tokens
fn pair_42() { let _ = alert_rules::table.inner_join(ca_credentials::table.on(true.into_sql::<Bool>())).select((alert_rules::id, ca_credentials::id)); } // alert_rules x ca_credentials
fn pair_43() { let _ = alert_rules::table.inner_join(cluster_invitations::table.on(true.into_sql::<Bool>())).select((alert_rules::id, cluster_invitations::id)); } // alert_rules x cluster_invitations
fn pair_44() { let _ = alert_rules::table.inner_join(cluster_join_otps::table.on(true.into_sql::<Bool>())).select((alert_rules::id, cluster_join_otps::cluster_id)); } // alert_rules x cluster_join_otps
fn pair_45() { let _ = alert_rules::table.inner_join(cluster_members::table.on(true.into_sql::<Bool>())).select((alert_rules::id, cluster_members::cluster_id)); } // alert_rules x cluster_members
fn pair_46() { let _ = alert_rules::table.inner_join(clusters::table.on(true.into_sql::<Bool>())).select((alert_rules::id, clusters::id)); } // alert_rules x clusters
fn pair_47() { let _ = alert_rules::table.inner_join(email_verification_daily_total::table.on(true.into_sql::<Bool>())).select((alert_rules::id, email_verification_daily_total::day_start)); } // alert_rules x email_verification_daily_total
fn pair_48() { let _ = alert_rules::table.inner_join(email_verification_sends::table.on(true.into_sql::<Bool>())).select((alert_rules::id, email_verification_sends::address_hash)); } // alert_rules x email_verification_sends
fn pair_49() { let _ = alert_rules::table.inner_join(email_verification_user_sends::table.on(true.into_sql::<Bool>())).select((alert_rules::id, email_verification_user_sends::user_id)); } // alert_rules x email_verification_user_sends
fn pair_50() { let _ = alert_rules::table.inner_join(geo_blocks::table.on(true.into_sql::<Bool>())).select((alert_rules::id, geo_blocks::id)); } // alert_rules x geo_blocks
fn pair_51() { let _ = alert_rules::table.inner_join(global_geo_blocks::table.on(true.into_sql::<Bool>())).select((alert_rules::id, global_geo_blocks::id)); } // alert_rules x global_geo_blocks
fn pair_52() { let _ = alert_rules::table.inner_join(incident_events::table.on(true.into_sql::<Bool>())).select((alert_rules::id, incident_events::id)); } // alert_rules x incident_events
fn pair_53() { let _ = alert_rules::table.inner_join(incident_metric_snapshots::table.on(true.into_sql::<Bool>())).select((alert_rules::id, incident_metric_snapshots::id)); } // alert_rules x incident_metric_snapshots
fn pair_54() { let _ = alert_rules::table.inner_join(incidents::table.on(true.into_sql::<Bool>())).select((alert_rules::id, incidents::id)); } // alert_rules x incidents
fn pair_55() { let _ = alert_rules::table.inner_join(licenses::table.on(true.into_sql::<Bool>())).select((alert_rules::id, licenses::id)); } // alert_rules x licenses
fn pair_56() { let _ = alert_rules::table.inner_join(mcp_token_grants::table.on(true.into_sql::<Bool>())).select((alert_rules::id, mcp_token_grants::token_id)); } // alert_rules x mcp_token_grants
fn pair_57() { let _ = alert_rules::table.inner_join(mcp_tokens::table.on(true.into_sql::<Bool>())).select((alert_rules::id, mcp_tokens::id)); } // alert_rules x mcp_tokens
fn pair_58() { let _ = alert_rules::table.inner_join(metric_maintenance_state::table.on(true.into_sql::<Bool>())).select((alert_rules::id, metric_maintenance_state::name)); } // alert_rules x metric_maintenance_state
fn pair_59() { let _ = alert_rules::table.inner_join(metric_samples::table.on(true.into_sql::<Bool>())).select((alert_rules::id, metric_samples::server_id)); } // alert_rules x metric_samples
fn pair_60() { let _ = alert_rules::table.inner_join(metric_samples_1m::table.on(true.into_sql::<Bool>())).select((alert_rules::id, metric_samples_1m::bucket)); } // alert_rules x metric_samples_1m
fn pair_61() { let _ = alert_rules::table.inner_join(notification_channels::table.on(true.into_sql::<Bool>())).select((alert_rules::id, notification_channels::id)); } // alert_rules x notification_channels
fn pair_62() { let _ = alert_rules::table.inner_join(notification_dead_letters::table.on(true.into_sql::<Bool>())).select((alert_rules::id, notification_dead_letters::id)); } // alert_rules x notification_dead_letters
fn pair_63() { let _ = alert_rules::table.inner_join(notification_deliveries::table.on(true.into_sql::<Bool>())).select((alert_rules::id, notification_deliveries::id)); } // alert_rules x notification_deliveries
fn pair_64() { let _ = alert_rules::table.inner_join(notification_policy_clusters::table.on(true.into_sql::<Bool>())).select((alert_rules::id, notification_policy_clusters::cluster_id)); } // alert_rules x notification_policy_clusters
fn pair_65() { let _ = alert_rules::table.inner_join(notification_policy_log::table.on(true.into_sql::<Bool>())).select((alert_rules::id, notification_policy_log::id)); } // alert_rules x notification_policy_log
fn pair_66() { let _ = alert_rules::table.inner_join(notification_policy_outbox::table.on(true.into_sql::<Bool>())).select((alert_rules::id, notification_policy_outbox::id)); } // alert_rules x notification_policy_outbox
fn pair_67() { let _ = alert_rules::table.inner_join(notification_policy_rows::table.on(true.into_sql::<Bool>())).select((alert_rules::id, notification_policy_rows::cluster_id)); } // alert_rules x notification_policy_rows
fn pair_68() { let _ = alert_rules::table.inner_join(otps::table.on(true.into_sql::<Bool>())).select((alert_rules::id, otps::otp_type)); } // alert_rules x otps
fn pair_69() { let _ = alert_rules::table.inner_join(process_favorites::table.on(true.into_sql::<Bool>())).select((alert_rules::id, process_favorites::id)); } // alert_rules x process_favorites
fn pair_70() { let _ = alert_rules::table.inner_join(refresh_tokens::table.on(true.into_sql::<Bool>())).select((alert_rules::id, refresh_tokens::token)); } // alert_rules x refresh_tokens
fn pair_71() { let _ = alert_rules::table.inner_join(revoked_agent_certs::table.on(true.into_sql::<Bool>())).select((alert_rules::id, revoked_agent_certs::serial_hex)); } // alert_rules x revoked_agent_certs
fn pair_72() { let _ = alert_rules::table.inner_join(server_license_assignments::table.on(true.into_sql::<Bool>())).select((alert_rules::id, server_license_assignments::id)); } // alert_rules x server_license_assignments
fn pair_73() { let _ = alert_rules::table.inner_join(server_mcp_settings::table.on(true.into_sql::<Bool>())).select((alert_rules::id, server_mcp_settings::server_id)); } // alert_rules x server_mcp_settings
fn pair_74() { let _ = alert_rules::table.inner_join(server_reconnect_otps::table.on(true.into_sql::<Bool>())).select((alert_rules::id, server_reconnect_otps::server_id)); } // alert_rules x server_reconnect_otps
fn pair_75() { let _ = alert_rules::table.inner_join(servers::table.on(true.into_sql::<Bool>())).select((alert_rules::id, servers::id)); } // alert_rules x servers
fn pair_76() { let _ = alert_rules::table.inner_join(telegram_link_tokens::table.on(true.into_sql::<Bool>())).select((alert_rules::id, telegram_link_tokens::id)); } // alert_rules x telegram_link_tokens
fn pair_77() { let _ = app_users::table.inner_join(audit_log::table.on(true.into_sql::<Bool>())).select((app_users::id, audit_log::id)); } // app_users x audit_log
fn pair_78() { let _ = app_users::table.inner_join(bootstrap_tokens::table.on(true.into_sql::<Bool>())).select((app_users::id, bootstrap_tokens::token_hash)); } // app_users x bootstrap_tokens
fn pair_79() { let _ = app_users::table.inner_join(ca_credentials::table.on(true.into_sql::<Bool>())).select((app_users::id, ca_credentials::id)); } // app_users x ca_credentials
fn pair_80() { let _ = app_users::table.inner_join(cluster_invitations::table.on(true.into_sql::<Bool>())).select((app_users::id, cluster_invitations::id)); } // app_users x cluster_invitations
fn pair_81() { let _ = app_users::table.inner_join(cluster_join_otps::table.on(true.into_sql::<Bool>())).select((app_users::id, cluster_join_otps::cluster_id)); } // app_users x cluster_join_otps
fn pair_82() { let _ = app_users::table.inner_join(cluster_members::table.on(true.into_sql::<Bool>())).select((app_users::id, cluster_members::cluster_id)); } // app_users x cluster_members
fn pair_83() { let _ = app_users::table.inner_join(clusters::table.on(true.into_sql::<Bool>())).select((app_users::id, clusters::id)); } // app_users x clusters
fn pair_84() { let _ = app_users::table.inner_join(email_verification_daily_total::table.on(true.into_sql::<Bool>())).select((app_users::id, email_verification_daily_total::day_start)); } // app_users x email_verification_daily_total
fn pair_85() { let _ = app_users::table.inner_join(email_verification_sends::table.on(true.into_sql::<Bool>())).select((app_users::id, email_verification_sends::address_hash)); } // app_users x email_verification_sends
fn pair_86() { let _ = app_users::table.inner_join(email_verification_user_sends::table.on(true.into_sql::<Bool>())).select((app_users::id, email_verification_user_sends::user_id)); } // app_users x email_verification_user_sends
fn pair_87() { let _ = app_users::table.inner_join(geo_blocks::table.on(true.into_sql::<Bool>())).select((app_users::id, geo_blocks::id)); } // app_users x geo_blocks
fn pair_88() { let _ = app_users::table.inner_join(global_geo_blocks::table.on(true.into_sql::<Bool>())).select((app_users::id, global_geo_blocks::id)); } // app_users x global_geo_blocks
fn pair_89() { let _ = app_users::table.inner_join(incident_events::table.on(true.into_sql::<Bool>())).select((app_users::id, incident_events::id)); } // app_users x incident_events
fn pair_90() { let _ = app_users::table.inner_join(incident_metric_snapshots::table.on(true.into_sql::<Bool>())).select((app_users::id, incident_metric_snapshots::id)); } // app_users x incident_metric_snapshots
fn pair_91() { let _ = app_users::table.inner_join(incidents::table.on(true.into_sql::<Bool>())).select((app_users::id, incidents::id)); } // app_users x incidents
fn pair_92() { let _ = app_users::table.inner_join(licenses::table.on(true.into_sql::<Bool>())).select((app_users::id, licenses::id)); } // app_users x licenses
fn pair_93() { let _ = app_users::table.inner_join(mcp_token_grants::table.on(true.into_sql::<Bool>())).select((app_users::id, mcp_token_grants::token_id)); } // app_users x mcp_token_grants
fn pair_94() { let _ = app_users::table.inner_join(mcp_tokens::table.on(true.into_sql::<Bool>())).select((app_users::id, mcp_tokens::id)); } // app_users x mcp_tokens
fn pair_95() { let _ = app_users::table.inner_join(metric_maintenance_state::table.on(true.into_sql::<Bool>())).select((app_users::id, metric_maintenance_state::name)); } // app_users x metric_maintenance_state
fn pair_96() { let _ = app_users::table.inner_join(metric_samples::table.on(true.into_sql::<Bool>())).select((app_users::id, metric_samples::server_id)); } // app_users x metric_samples
fn pair_97() { let _ = app_users::table.inner_join(metric_samples_1m::table.on(true.into_sql::<Bool>())).select((app_users::id, metric_samples_1m::bucket)); } // app_users x metric_samples_1m
fn pair_98() { let _ = app_users::table.inner_join(notification_channels::table.on(true.into_sql::<Bool>())).select((app_users::id, notification_channels::id)); } // app_users x notification_channels
fn pair_99() { let _ = app_users::table.inner_join(notification_dead_letters::table.on(true.into_sql::<Bool>())).select((app_users::id, notification_dead_letters::id)); } // app_users x notification_dead_letters
fn pair_100() { let _ = app_users::table.inner_join(notification_deliveries::table.on(true.into_sql::<Bool>())).select((app_users::id, notification_deliveries::id)); } // app_users x notification_deliveries
fn pair_101() { let _ = app_users::table.inner_join(notification_policy_clusters::table.on(true.into_sql::<Bool>())).select((app_users::id, notification_policy_clusters::cluster_id)); } // app_users x notification_policy_clusters
fn pair_102() { let _ = app_users::table.inner_join(notification_policy_log::table.on(true.into_sql::<Bool>())).select((app_users::id, notification_policy_log::id)); } // app_users x notification_policy_log
fn pair_103() { let _ = app_users::table.inner_join(notification_policy_outbox::table.on(true.into_sql::<Bool>())).select((app_users::id, notification_policy_outbox::id)); } // app_users x notification_policy_outbox
fn pair_104() { let _ = app_users::table.inner_join(notification_policy_rows::table.on(true.into_sql::<Bool>())).select((app_users::id, notification_policy_rows::cluster_id)); } // app_users x notification_policy_rows
fn pair_105() { let _ = app_users::table.inner_join(otps::table.on(true.into_sql::<Bool>())).select((app_users::id, otps::otp_type)); } // app_users x otps
fn pair_106() { let _ = app_users::table.inner_join(process_favorites::table.on(true.into_sql::<Bool>())).select((app_users::id, process_favorites::id)); } // app_users x process_favorites
fn pair_107() { let _ = app_users::table.inner_join(refresh_tokens::table.on(true.into_sql::<Bool>())).select((app_users::id, refresh_tokens::token)); } // app_users x refresh_tokens
fn pair_108() { let _ = app_users::table.inner_join(revoked_agent_certs::table.on(true.into_sql::<Bool>())).select((app_users::id, revoked_agent_certs::serial_hex)); } // app_users x revoked_agent_certs
fn pair_109() { let _ = app_users::table.inner_join(server_license_assignments::table.on(true.into_sql::<Bool>())).select((app_users::id, server_license_assignments::id)); } // app_users x server_license_assignments
fn pair_110() { let _ = app_users::table.inner_join(server_mcp_settings::table.on(true.into_sql::<Bool>())).select((app_users::id, server_mcp_settings::server_id)); } // app_users x server_mcp_settings
fn pair_111() { let _ = app_users::table.inner_join(server_reconnect_otps::table.on(true.into_sql::<Bool>())).select((app_users::id, server_reconnect_otps::server_id)); } // app_users x server_reconnect_otps
fn pair_112() { let _ = app_users::table.inner_join(servers::table.on(true.into_sql::<Bool>())).select((app_users::id, servers::id)); } // app_users x servers
fn pair_113() { let _ = app_users::table.inner_join(telegram_link_tokens::table.on(true.into_sql::<Bool>())).select((app_users::id, telegram_link_tokens::id)); } // app_users x telegram_link_tokens
fn pair_114() { let _ = audit_log::table.inner_join(bootstrap_tokens::table.on(true.into_sql::<Bool>())).select((audit_log::id, bootstrap_tokens::token_hash)); } // audit_log x bootstrap_tokens
fn pair_115() { let _ = audit_log::table.inner_join(ca_credentials::table.on(true.into_sql::<Bool>())).select((audit_log::id, ca_credentials::id)); } // audit_log x ca_credentials
fn pair_116() { let _ = audit_log::table.inner_join(cluster_invitations::table.on(true.into_sql::<Bool>())).select((audit_log::id, cluster_invitations::id)); } // audit_log x cluster_invitations
fn pair_117() { let _ = audit_log::table.inner_join(cluster_join_otps::table.on(true.into_sql::<Bool>())).select((audit_log::id, cluster_join_otps::cluster_id)); } // audit_log x cluster_join_otps
fn pair_118() { let _ = audit_log::table.inner_join(cluster_members::table.on(true.into_sql::<Bool>())).select((audit_log::id, cluster_members::cluster_id)); } // audit_log x cluster_members
fn pair_119() { let _ = audit_log::table.inner_join(clusters::table.on(true.into_sql::<Bool>())).select((audit_log::id, clusters::id)); } // audit_log x clusters
fn pair_120() { let _ = audit_log::table.inner_join(email_verification_daily_total::table.on(true.into_sql::<Bool>())).select((audit_log::id, email_verification_daily_total::day_start)); } // audit_log x email_verification_daily_total
fn pair_121() { let _ = audit_log::table.inner_join(email_verification_sends::table.on(true.into_sql::<Bool>())).select((audit_log::id, email_verification_sends::address_hash)); } // audit_log x email_verification_sends
fn pair_122() { let _ = audit_log::table.inner_join(email_verification_user_sends::table.on(true.into_sql::<Bool>())).select((audit_log::id, email_verification_user_sends::user_id)); } // audit_log x email_verification_user_sends
fn pair_123() { let _ = audit_log::table.inner_join(geo_blocks::table.on(true.into_sql::<Bool>())).select((audit_log::id, geo_blocks::id)); } // audit_log x geo_blocks
fn pair_124() { let _ = audit_log::table.inner_join(global_geo_blocks::table.on(true.into_sql::<Bool>())).select((audit_log::id, global_geo_blocks::id)); } // audit_log x global_geo_blocks
fn pair_125() { let _ = audit_log::table.inner_join(incident_events::table.on(true.into_sql::<Bool>())).select((audit_log::id, incident_events::id)); } // audit_log x incident_events
fn pair_126() { let _ = audit_log::table.inner_join(incident_metric_snapshots::table.on(true.into_sql::<Bool>())).select((audit_log::id, incident_metric_snapshots::id)); } // audit_log x incident_metric_snapshots
fn pair_127() { let _ = audit_log::table.inner_join(incidents::table.on(true.into_sql::<Bool>())).select((audit_log::id, incidents::id)); } // audit_log x incidents
fn pair_128() { let _ = audit_log::table.inner_join(licenses::table.on(true.into_sql::<Bool>())).select((audit_log::id, licenses::id)); } // audit_log x licenses
fn pair_129() { let _ = audit_log::table.inner_join(mcp_token_grants::table.on(true.into_sql::<Bool>())).select((audit_log::id, mcp_token_grants::token_id)); } // audit_log x mcp_token_grants
fn pair_130() { let _ = audit_log::table.inner_join(mcp_tokens::table.on(true.into_sql::<Bool>())).select((audit_log::id, mcp_tokens::id)); } // audit_log x mcp_tokens
fn pair_131() { let _ = audit_log::table.inner_join(metric_maintenance_state::table.on(true.into_sql::<Bool>())).select((audit_log::id, metric_maintenance_state::name)); } // audit_log x metric_maintenance_state
fn pair_132() { let _ = audit_log::table.inner_join(metric_samples::table.on(true.into_sql::<Bool>())).select((audit_log::id, metric_samples::server_id)); } // audit_log x metric_samples
fn pair_133() { let _ = audit_log::table.inner_join(metric_samples_1m::table.on(true.into_sql::<Bool>())).select((audit_log::id, metric_samples_1m::bucket)); } // audit_log x metric_samples_1m
fn pair_134() { let _ = audit_log::table.inner_join(notification_channels::table.on(true.into_sql::<Bool>())).select((audit_log::id, notification_channels::id)); } // audit_log x notification_channels
fn pair_135() { let _ = audit_log::table.inner_join(notification_dead_letters::table.on(true.into_sql::<Bool>())).select((audit_log::id, notification_dead_letters::id)); } // audit_log x notification_dead_letters
fn pair_136() { let _ = audit_log::table.inner_join(notification_deliveries::table.on(true.into_sql::<Bool>())).select((audit_log::id, notification_deliveries::id)); } // audit_log x notification_deliveries
fn pair_137() { let _ = audit_log::table.inner_join(notification_policy_clusters::table.on(true.into_sql::<Bool>())).select((audit_log::id, notification_policy_clusters::cluster_id)); } // audit_log x notification_policy_clusters
fn pair_138() { let _ = audit_log::table.inner_join(notification_policy_log::table.on(true.into_sql::<Bool>())).select((audit_log::id, notification_policy_log::id)); } // audit_log x notification_policy_log
fn pair_139() { let _ = audit_log::table.inner_join(notification_policy_outbox::table.on(true.into_sql::<Bool>())).select((audit_log::id, notification_policy_outbox::id)); } // audit_log x notification_policy_outbox
fn pair_140() { let _ = audit_log::table.inner_join(notification_policy_rows::table.on(true.into_sql::<Bool>())).select((audit_log::id, notification_policy_rows::cluster_id)); } // audit_log x notification_policy_rows
fn pair_141() { let _ = audit_log::table.inner_join(otps::table.on(true.into_sql::<Bool>())).select((audit_log::id, otps::otp_type)); } // audit_log x otps
fn pair_142() { let _ = audit_log::table.inner_join(process_favorites::table.on(true.into_sql::<Bool>())).select((audit_log::id, process_favorites::id)); } // audit_log x process_favorites
fn pair_143() { let _ = audit_log::table.inner_join(refresh_tokens::table.on(true.into_sql::<Bool>())).select((audit_log::id, refresh_tokens::token)); } // audit_log x refresh_tokens
fn pair_144() { let _ = audit_log::table.inner_join(revoked_agent_certs::table.on(true.into_sql::<Bool>())).select((audit_log::id, revoked_agent_certs::serial_hex)); } // audit_log x revoked_agent_certs
fn pair_145() { let _ = audit_log::table.inner_join(server_license_assignments::table.on(true.into_sql::<Bool>())).select((audit_log::id, server_license_assignments::id)); } // audit_log x server_license_assignments
fn pair_146() { let _ = audit_log::table.inner_join(server_mcp_settings::table.on(true.into_sql::<Bool>())).select((audit_log::id, server_mcp_settings::server_id)); } // audit_log x server_mcp_settings
fn pair_147() { let _ = audit_log::table.inner_join(server_reconnect_otps::table.on(true.into_sql::<Bool>())).select((audit_log::id, server_reconnect_otps::server_id)); } // audit_log x server_reconnect_otps
fn pair_148() { let _ = audit_log::table.inner_join(servers::table.on(true.into_sql::<Bool>())).select((audit_log::id, servers::id)); } // audit_log x servers
fn pair_149() { let _ = audit_log::table.inner_join(telegram_link_tokens::table.on(true.into_sql::<Bool>())).select((audit_log::id, telegram_link_tokens::id)); } // audit_log x telegram_link_tokens
fn pair_150() { let _ = bootstrap_tokens::table.inner_join(ca_credentials::table.on(true.into_sql::<Bool>())).select((bootstrap_tokens::token_hash, ca_credentials::id)); } // bootstrap_tokens x ca_credentials
fn pair_151() { let _ = bootstrap_tokens::table.inner_join(cluster_invitations::table.on(true.into_sql::<Bool>())).select((bootstrap_tokens::token_hash, cluster_invitations::id)); } // bootstrap_tokens x cluster_invitations
fn pair_152() { let _ = bootstrap_tokens::table.inner_join(cluster_join_otps::table.on(true.into_sql::<Bool>())).select((bootstrap_tokens::token_hash, cluster_join_otps::cluster_id)); } // bootstrap_tokens x cluster_join_otps
fn pair_153() { let _ = bootstrap_tokens::table.inner_join(cluster_members::table.on(true.into_sql::<Bool>())).select((bootstrap_tokens::token_hash, cluster_members::cluster_id)); } // bootstrap_tokens x cluster_members
fn pair_154() { let _ = bootstrap_tokens::table.inner_join(clusters::table.on(true.into_sql::<Bool>())).select((bootstrap_tokens::token_hash, clusters::id)); } // bootstrap_tokens x clusters
fn pair_155() { let _ = bootstrap_tokens::table.inner_join(email_verification_daily_total::table.on(true.into_sql::<Bool>())).select((bootstrap_tokens::token_hash, email_verification_daily_total::day_start)); } // bootstrap_tokens x email_verification_daily_total
fn pair_156() { let _ = bootstrap_tokens::table.inner_join(email_verification_sends::table.on(true.into_sql::<Bool>())).select((bootstrap_tokens::token_hash, email_verification_sends::address_hash)); } // bootstrap_tokens x email_verification_sends
fn pair_157() { let _ = bootstrap_tokens::table.inner_join(email_verification_user_sends::table.on(true.into_sql::<Bool>())).select((bootstrap_tokens::token_hash, email_verification_user_sends::user_id)); } // bootstrap_tokens x email_verification_user_sends
fn pair_158() { let _ = bootstrap_tokens::table.inner_join(geo_blocks::table.on(true.into_sql::<Bool>())).select((bootstrap_tokens::token_hash, geo_blocks::id)); } // bootstrap_tokens x geo_blocks
fn pair_159() { let _ = bootstrap_tokens::table.inner_join(global_geo_blocks::table.on(true.into_sql::<Bool>())).select((bootstrap_tokens::token_hash, global_geo_blocks::id)); } // bootstrap_tokens x global_geo_blocks
fn pair_160() { let _ = bootstrap_tokens::table.inner_join(incident_events::table.on(true.into_sql::<Bool>())).select((bootstrap_tokens::token_hash, incident_events::id)); } // bootstrap_tokens x incident_events
fn pair_161() { let _ = bootstrap_tokens::table.inner_join(incident_metric_snapshots::table.on(true.into_sql::<Bool>())).select((bootstrap_tokens::token_hash, incident_metric_snapshots::id)); } // bootstrap_tokens x incident_metric_snapshots
fn pair_162() { let _ = bootstrap_tokens::table.inner_join(incidents::table.on(true.into_sql::<Bool>())).select((bootstrap_tokens::token_hash, incidents::id)); } // bootstrap_tokens x incidents
fn pair_163() { let _ = bootstrap_tokens::table.inner_join(licenses::table.on(true.into_sql::<Bool>())).select((bootstrap_tokens::token_hash, licenses::id)); } // bootstrap_tokens x licenses
fn pair_164() { let _ = bootstrap_tokens::table.inner_join(mcp_token_grants::table.on(true.into_sql::<Bool>())).select((bootstrap_tokens::token_hash, mcp_token_grants::token_id)); } // bootstrap_tokens x mcp_token_grants
fn pair_165() { let _ = bootstrap_tokens::table.inner_join(mcp_tokens::table.on(true.into_sql::<Bool>())).select((bootstrap_tokens::token_hash, mcp_tokens::id)); } // bootstrap_tokens x mcp_tokens
fn pair_166() { let _ = bootstrap_tokens::table.inner_join(metric_maintenance_state::table.on(true.into_sql::<Bool>())).select((bootstrap_tokens::token_hash, metric_maintenance_state::name)); } // bootstrap_tokens x metric_maintenance_state
fn pair_167() { let _ = bootstrap_tokens::table.inner_join(metric_samples::table.on(true.into_sql::<Bool>())).select((bootstrap_tokens::token_hash, metric_samples::server_id)); } // bootstrap_tokens x metric_samples
fn pair_168() { let _ = bootstrap_tokens::table.inner_join(metric_samples_1m::table.on(true.into_sql::<Bool>())).select((bootstrap_tokens::token_hash, metric_samples_1m::bucket)); } // bootstrap_tokens x metric_samples_1m
fn pair_169() { let _ = bootstrap_tokens::table.inner_join(notification_channels::table.on(true.into_sql::<Bool>())).select((bootstrap_tokens::token_hash, notification_channels::id)); } // bootstrap_tokens x notification_channels
fn pair_170() { let _ = bootstrap_tokens::table.inner_join(notification_dead_letters::table.on(true.into_sql::<Bool>())).select((bootstrap_tokens::token_hash, notification_dead_letters::id)); } // bootstrap_tokens x notification_dead_letters
fn pair_171() { let _ = bootstrap_tokens::table.inner_join(notification_deliveries::table.on(true.into_sql::<Bool>())).select((bootstrap_tokens::token_hash, notification_deliveries::id)); } // bootstrap_tokens x notification_deliveries
fn pair_172() { let _ = bootstrap_tokens::table.inner_join(notification_policy_clusters::table.on(true.into_sql::<Bool>())).select((bootstrap_tokens::token_hash, notification_policy_clusters::cluster_id)); } // bootstrap_tokens x notification_policy_clusters
fn pair_173() { let _ = bootstrap_tokens::table.inner_join(notification_policy_log::table.on(true.into_sql::<Bool>())).select((bootstrap_tokens::token_hash, notification_policy_log::id)); } // bootstrap_tokens x notification_policy_log
fn pair_174() { let _ = bootstrap_tokens::table.inner_join(notification_policy_outbox::table.on(true.into_sql::<Bool>())).select((bootstrap_tokens::token_hash, notification_policy_outbox::id)); } // bootstrap_tokens x notification_policy_outbox
fn pair_175() { let _ = bootstrap_tokens::table.inner_join(notification_policy_rows::table.on(true.into_sql::<Bool>())).select((bootstrap_tokens::token_hash, notification_policy_rows::cluster_id)); } // bootstrap_tokens x notification_policy_rows
fn pair_176() { let _ = bootstrap_tokens::table.inner_join(otps::table.on(true.into_sql::<Bool>())).select((bootstrap_tokens::token_hash, otps::otp_type)); } // bootstrap_tokens x otps
fn pair_177() { let _ = bootstrap_tokens::table.inner_join(process_favorites::table.on(true.into_sql::<Bool>())).select((bootstrap_tokens::token_hash, process_favorites::id)); } // bootstrap_tokens x process_favorites
fn pair_178() { let _ = bootstrap_tokens::table.inner_join(refresh_tokens::table.on(true.into_sql::<Bool>())).select((bootstrap_tokens::token_hash, refresh_tokens::token)); } // bootstrap_tokens x refresh_tokens
fn pair_179() { let _ = bootstrap_tokens::table.inner_join(revoked_agent_certs::table.on(true.into_sql::<Bool>())).select((bootstrap_tokens::token_hash, revoked_agent_certs::serial_hex)); } // bootstrap_tokens x revoked_agent_certs
fn pair_180() { let _ = bootstrap_tokens::table.inner_join(server_license_assignments::table.on(true.into_sql::<Bool>())).select((bootstrap_tokens::token_hash, server_license_assignments::id)); } // bootstrap_tokens x server_license_assignments
fn pair_181() { let _ = bootstrap_tokens::table.inner_join(server_mcp_settings::table.on(true.into_sql::<Bool>())).select((bootstrap_tokens::token_hash, server_mcp_settings::server_id)); } // bootstrap_tokens x server_mcp_settings
fn pair_182() { let _ = bootstrap_tokens::table.inner_join(server_reconnect_otps::table.on(true.into_sql::<Bool>())).select((bootstrap_tokens::token_hash, server_reconnect_otps::server_id)); } // bootstrap_tokens x server_reconnect_otps
fn pair_183() { let _ = bootstrap_tokens::table.inner_join(servers::table.on(true.into_sql::<Bool>())).select((bootstrap_tokens::token_hash, servers::id)); } // bootstrap_tokens x servers
fn pair_184() { let _ = bootstrap_tokens::table.inner_join(telegram_link_tokens::table.on(true.into_sql::<Bool>())).select((bootstrap_tokens::token_hash, telegram_link_tokens::id)); } // bootstrap_tokens x telegram_link_tokens
fn pair_185() { let _ = ca_credentials::table.inner_join(cluster_invitations::table.on(true.into_sql::<Bool>())).select((ca_credentials::id, cluster_invitations::id)); } // ca_credentials x cluster_invitations
fn pair_186() { let _ = ca_credentials::table.inner_join(cluster_join_otps::table.on(true.into_sql::<Bool>())).select((ca_credentials::id, cluster_join_otps::cluster_id)); } // ca_credentials x cluster_join_otps
fn pair_187() { let _ = ca_credentials::table.inner_join(cluster_members::table.on(true.into_sql::<Bool>())).select((ca_credentials::id, cluster_members::cluster_id)); } // ca_credentials x cluster_members
fn pair_188() { let _ = ca_credentials::table.inner_join(clusters::table.on(true.into_sql::<Bool>())).select((ca_credentials::id, clusters::id)); } // ca_credentials x clusters
fn pair_189() { let _ = ca_credentials::table.inner_join(email_verification_daily_total::table.on(true.into_sql::<Bool>())).select((ca_credentials::id, email_verification_daily_total::day_start)); } // ca_credentials x email_verification_daily_total
fn pair_190() { let _ = ca_credentials::table.inner_join(email_verification_sends::table.on(true.into_sql::<Bool>())).select((ca_credentials::id, email_verification_sends::address_hash)); } // ca_credentials x email_verification_sends
fn pair_191() { let _ = ca_credentials::table.inner_join(email_verification_user_sends::table.on(true.into_sql::<Bool>())).select((ca_credentials::id, email_verification_user_sends::user_id)); } // ca_credentials x email_verification_user_sends
fn pair_192() { let _ = ca_credentials::table.inner_join(geo_blocks::table.on(true.into_sql::<Bool>())).select((ca_credentials::id, geo_blocks::id)); } // ca_credentials x geo_blocks
fn pair_193() { let _ = ca_credentials::table.inner_join(global_geo_blocks::table.on(true.into_sql::<Bool>())).select((ca_credentials::id, global_geo_blocks::id)); } // ca_credentials x global_geo_blocks
fn pair_194() { let _ = ca_credentials::table.inner_join(incident_events::table.on(true.into_sql::<Bool>())).select((ca_credentials::id, incident_events::id)); } // ca_credentials x incident_events
fn pair_195() { let _ = ca_credentials::table.inner_join(incident_metric_snapshots::table.on(true.into_sql::<Bool>())).select((ca_credentials::id, incident_metric_snapshots::id)); } // ca_credentials x incident_metric_snapshots
fn pair_196() { let _ = ca_credentials::table.inner_join(incidents::table.on(true.into_sql::<Bool>())).select((ca_credentials::id, incidents::id)); } // ca_credentials x incidents
fn pair_197() { let _ = ca_credentials::table.inner_join(licenses::table.on(true.into_sql::<Bool>())).select((ca_credentials::id, licenses::id)); } // ca_credentials x licenses
fn pair_198() { let _ = ca_credentials::table.inner_join(mcp_token_grants::table.on(true.into_sql::<Bool>())).select((ca_credentials::id, mcp_token_grants::token_id)); } // ca_credentials x mcp_token_grants
fn pair_199() { let _ = ca_credentials::table.inner_join(mcp_tokens::table.on(true.into_sql::<Bool>())).select((ca_credentials::id, mcp_tokens::id)); } // ca_credentials x mcp_tokens
fn pair_200() { let _ = ca_credentials::table.inner_join(metric_maintenance_state::table.on(true.into_sql::<Bool>())).select((ca_credentials::id, metric_maintenance_state::name)); } // ca_credentials x metric_maintenance_state
fn pair_201() { let _ = ca_credentials::table.inner_join(metric_samples::table.on(true.into_sql::<Bool>())).select((ca_credentials::id, metric_samples::server_id)); } // ca_credentials x metric_samples
fn pair_202() { let _ = ca_credentials::table.inner_join(metric_samples_1m::table.on(true.into_sql::<Bool>())).select((ca_credentials::id, metric_samples_1m::bucket)); } // ca_credentials x metric_samples_1m
fn pair_203() { let _ = ca_credentials::table.inner_join(notification_channels::table.on(true.into_sql::<Bool>())).select((ca_credentials::id, notification_channels::id)); } // ca_credentials x notification_channels
fn pair_204() { let _ = ca_credentials::table.inner_join(notification_dead_letters::table.on(true.into_sql::<Bool>())).select((ca_credentials::id, notification_dead_letters::id)); } // ca_credentials x notification_dead_letters
fn pair_205() { let _ = ca_credentials::table.inner_join(notification_deliveries::table.on(true.into_sql::<Bool>())).select((ca_credentials::id, notification_deliveries::id)); } // ca_credentials x notification_deliveries
fn pair_206() { let _ = ca_credentials::table.inner_join(notification_policy_clusters::table.on(true.into_sql::<Bool>())).select((ca_credentials::id, notification_policy_clusters::cluster_id)); } // ca_credentials x notification_policy_clusters
fn pair_207() { let _ = ca_credentials::table.inner_join(notification_policy_log::table.on(true.into_sql::<Bool>())).select((ca_credentials::id, notification_policy_log::id)); } // ca_credentials x notification_policy_log
fn pair_208() { let _ = ca_credentials::table.inner_join(notification_policy_outbox::table.on(true.into_sql::<Bool>())).select((ca_credentials::id, notification_policy_outbox::id)); } // ca_credentials x notification_policy_outbox
fn pair_209() { let _ = ca_credentials::table.inner_join(notification_policy_rows::table.on(true.into_sql::<Bool>())).select((ca_credentials::id, notification_policy_rows::cluster_id)); } // ca_credentials x notification_policy_rows
fn pair_210() { let _ = ca_credentials::table.inner_join(otps::table.on(true.into_sql::<Bool>())).select((ca_credentials::id, otps::otp_type)); } // ca_credentials x otps
fn pair_211() { let _ = ca_credentials::table.inner_join(process_favorites::table.on(true.into_sql::<Bool>())).select((ca_credentials::id, process_favorites::id)); } // ca_credentials x process_favorites
fn pair_212() { let _ = ca_credentials::table.inner_join(refresh_tokens::table.on(true.into_sql::<Bool>())).select((ca_credentials::id, refresh_tokens::token)); } // ca_credentials x refresh_tokens
fn pair_213() { let _ = ca_credentials::table.inner_join(revoked_agent_certs::table.on(true.into_sql::<Bool>())).select((ca_credentials::id, revoked_agent_certs::serial_hex)); } // ca_credentials x revoked_agent_certs
fn pair_214() { let _ = ca_credentials::table.inner_join(server_license_assignments::table.on(true.into_sql::<Bool>())).select((ca_credentials::id, server_license_assignments::id)); } // ca_credentials x server_license_assignments
fn pair_215() { let _ = ca_credentials::table.inner_join(server_mcp_settings::table.on(true.into_sql::<Bool>())).select((ca_credentials::id, server_mcp_settings::server_id)); } // ca_credentials x server_mcp_settings
fn pair_216() { let _ = ca_credentials::table.inner_join(server_reconnect_otps::table.on(true.into_sql::<Bool>())).select((ca_credentials::id, server_reconnect_otps::server_id)); } // ca_credentials x server_reconnect_otps
fn pair_217() { let _ = ca_credentials::table.inner_join(servers::table.on(true.into_sql::<Bool>())).select((ca_credentials::id, servers::id)); } // ca_credentials x servers
fn pair_218() { let _ = ca_credentials::table.inner_join(telegram_link_tokens::table.on(true.into_sql::<Bool>())).select((ca_credentials::id, telegram_link_tokens::id)); } // ca_credentials x telegram_link_tokens
fn pair_219() { let _ = cluster_invitations::table.inner_join(cluster_join_otps::table.on(true.into_sql::<Bool>())).select((cluster_invitations::id, cluster_join_otps::cluster_id)); } // cluster_invitations x cluster_join_otps
fn pair_220() { let _ = cluster_invitations::table.inner_join(cluster_members::table.on(true.into_sql::<Bool>())).select((cluster_invitations::id, cluster_members::cluster_id)); } // cluster_invitations x cluster_members
fn pair_221() { let _ = cluster_invitations::table.inner_join(clusters::table.on(true.into_sql::<Bool>())).select((cluster_invitations::id, clusters::id)); } // cluster_invitations x clusters
fn pair_222() { let _ = cluster_invitations::table.inner_join(email_verification_daily_total::table.on(true.into_sql::<Bool>())).select((cluster_invitations::id, email_verification_daily_total::day_start)); } // cluster_invitations x email_verification_daily_total
fn pair_223() { let _ = cluster_invitations::table.inner_join(email_verification_sends::table.on(true.into_sql::<Bool>())).select((cluster_invitations::id, email_verification_sends::address_hash)); } // cluster_invitations x email_verification_sends
fn pair_224() { let _ = cluster_invitations::table.inner_join(email_verification_user_sends::table.on(true.into_sql::<Bool>())).select((cluster_invitations::id, email_verification_user_sends::user_id)); } // cluster_invitations x email_verification_user_sends
fn pair_225() { let _ = cluster_invitations::table.inner_join(geo_blocks::table.on(true.into_sql::<Bool>())).select((cluster_invitations::id, geo_blocks::id)); } // cluster_invitations x geo_blocks
fn pair_226() { let _ = cluster_invitations::table.inner_join(global_geo_blocks::table.on(true.into_sql::<Bool>())).select((cluster_invitations::id, global_geo_blocks::id)); } // cluster_invitations x global_geo_blocks
fn pair_227() { let _ = cluster_invitations::table.inner_join(incident_events::table.on(true.into_sql::<Bool>())).select((cluster_invitations::id, incident_events::id)); } // cluster_invitations x incident_events
fn pair_228() { let _ = cluster_invitations::table.inner_join(incident_metric_snapshots::table.on(true.into_sql::<Bool>())).select((cluster_invitations::id, incident_metric_snapshots::id)); } // cluster_invitations x incident_metric_snapshots
fn pair_229() { let _ = cluster_invitations::table.inner_join(incidents::table.on(true.into_sql::<Bool>())).select((cluster_invitations::id, incidents::id)); } // cluster_invitations x incidents
fn pair_230() { let _ = cluster_invitations::table.inner_join(licenses::table.on(true.into_sql::<Bool>())).select((cluster_invitations::id, licenses::id)); } // cluster_invitations x licenses
fn pair_231() { let _ = cluster_invitations::table.inner_join(mcp_token_grants::table.on(true.into_sql::<Bool>())).select((cluster_invitations::id, mcp_token_grants::token_id)); } // cluster_invitations x mcp_token_grants
fn pair_232() { let _ = cluster_invitations::table.inner_join(mcp_tokens::table.on(true.into_sql::<Bool>())).select((cluster_invitations::id, mcp_tokens::id)); } // cluster_invitations x mcp_tokens
fn pair_233() { let _ = cluster_invitations::table.inner_join(metric_maintenance_state::table.on(true.into_sql::<Bool>())).select((cluster_invitations::id, metric_maintenance_state::name)); } // cluster_invitations x metric_maintenance_state
fn pair_234() { let _ = cluster_invitations::table.inner_join(metric_samples::table.on(true.into_sql::<Bool>())).select((cluster_invitations::id, metric_samples::server_id)); } // cluster_invitations x metric_samples
fn pair_235() { let _ = cluster_invitations::table.inner_join(metric_samples_1m::table.on(true.into_sql::<Bool>())).select((cluster_invitations::id, metric_samples_1m::bucket)); } // cluster_invitations x metric_samples_1m
fn pair_236() { let _ = cluster_invitations::table.inner_join(notification_channels::table.on(true.into_sql::<Bool>())).select((cluster_invitations::id, notification_channels::id)); } // cluster_invitations x notification_channels
fn pair_237() { let _ = cluster_invitations::table.inner_join(notification_dead_letters::table.on(true.into_sql::<Bool>())).select((cluster_invitations::id, notification_dead_letters::id)); } // cluster_invitations x notification_dead_letters
fn pair_238() { let _ = cluster_invitations::table.inner_join(notification_deliveries::table.on(true.into_sql::<Bool>())).select((cluster_invitations::id, notification_deliveries::id)); } // cluster_invitations x notification_deliveries
fn pair_239() { let _ = cluster_invitations::table.inner_join(notification_policy_clusters::table.on(true.into_sql::<Bool>())).select((cluster_invitations::id, notification_policy_clusters::cluster_id)); } // cluster_invitations x notification_policy_clusters
fn pair_240() { let _ = cluster_invitations::table.inner_join(notification_policy_log::table.on(true.into_sql::<Bool>())).select((cluster_invitations::id, notification_policy_log::id)); } // cluster_invitations x notification_policy_log
fn pair_241() { let _ = cluster_invitations::table.inner_join(notification_policy_outbox::table.on(true.into_sql::<Bool>())).select((cluster_invitations::id, notification_policy_outbox::id)); } // cluster_invitations x notification_policy_outbox
fn pair_242() { let _ = cluster_invitations::table.inner_join(notification_policy_rows::table.on(true.into_sql::<Bool>())).select((cluster_invitations::id, notification_policy_rows::cluster_id)); } // cluster_invitations x notification_policy_rows
fn pair_243() { let _ = cluster_invitations::table.inner_join(otps::table.on(true.into_sql::<Bool>())).select((cluster_invitations::id, otps::otp_type)); } // cluster_invitations x otps
fn pair_244() { let _ = cluster_invitations::table.inner_join(process_favorites::table.on(true.into_sql::<Bool>())).select((cluster_invitations::id, process_favorites::id)); } // cluster_invitations x process_favorites
fn pair_245() { let _ = cluster_invitations::table.inner_join(refresh_tokens::table.on(true.into_sql::<Bool>())).select((cluster_invitations::id, refresh_tokens::token)); } // cluster_invitations x refresh_tokens
fn pair_246() { let _ = cluster_invitations::table.inner_join(revoked_agent_certs::table.on(true.into_sql::<Bool>())).select((cluster_invitations::id, revoked_agent_certs::serial_hex)); } // cluster_invitations x revoked_agent_certs
fn pair_247() { let _ = cluster_invitations::table.inner_join(server_license_assignments::table.on(true.into_sql::<Bool>())).select((cluster_invitations::id, server_license_assignments::id)); } // cluster_invitations x server_license_assignments
fn pair_248() { let _ = cluster_invitations::table.inner_join(server_mcp_settings::table.on(true.into_sql::<Bool>())).select((cluster_invitations::id, server_mcp_settings::server_id)); } // cluster_invitations x server_mcp_settings
fn pair_249() { let _ = cluster_invitations::table.inner_join(server_reconnect_otps::table.on(true.into_sql::<Bool>())).select((cluster_invitations::id, server_reconnect_otps::server_id)); } // cluster_invitations x server_reconnect_otps
fn pair_250() { let _ = cluster_invitations::table.inner_join(servers::table.on(true.into_sql::<Bool>())).select((cluster_invitations::id, servers::id)); } // cluster_invitations x servers
fn pair_251() { let _ = cluster_invitations::table.inner_join(telegram_link_tokens::table.on(true.into_sql::<Bool>())).select((cluster_invitations::id, telegram_link_tokens::id)); } // cluster_invitations x telegram_link_tokens
fn pair_252() { let _ = cluster_join_otps::table.inner_join(cluster_members::table.on(true.into_sql::<Bool>())).select((cluster_join_otps::cluster_id, cluster_members::cluster_id)); } // cluster_join_otps x cluster_members
fn pair_253() { let _ = cluster_join_otps::table.inner_join(clusters::table.on(true.into_sql::<Bool>())).select((cluster_join_otps::cluster_id, clusters::id)); } // cluster_join_otps x clusters
fn pair_254() { let _ = cluster_join_otps::table.inner_join(email_verification_daily_total::table.on(true.into_sql::<Bool>())).select((cluster_join_otps::cluster_id, email_verification_daily_total::day_start)); } // cluster_join_otps x email_verification_daily_total
fn pair_255() { let _ = cluster_join_otps::table.inner_join(email_verification_sends::table.on(true.into_sql::<Bool>())).select((cluster_join_otps::cluster_id, email_verification_sends::address_hash)); } // cluster_join_otps x email_verification_sends
fn pair_256() { let _ = cluster_join_otps::table.inner_join(email_verification_user_sends::table.on(true.into_sql::<Bool>())).select((cluster_join_otps::cluster_id, email_verification_user_sends::user_id)); } // cluster_join_otps x email_verification_user_sends
fn pair_257() { let _ = cluster_join_otps::table.inner_join(geo_blocks::table.on(true.into_sql::<Bool>())).select((cluster_join_otps::cluster_id, geo_blocks::id)); } // cluster_join_otps x geo_blocks
fn pair_258() { let _ = cluster_join_otps::table.inner_join(global_geo_blocks::table.on(true.into_sql::<Bool>())).select((cluster_join_otps::cluster_id, global_geo_blocks::id)); } // cluster_join_otps x global_geo_blocks
fn pair_259() { let _ = cluster_join_otps::table.inner_join(incident_events::table.on(true.into_sql::<Bool>())).select((cluster_join_otps::cluster_id, incident_events::id)); } // cluster_join_otps x incident_events
fn pair_260() { let _ = cluster_join_otps::table.inner_join(incident_metric_snapshots::table.on(true.into_sql::<Bool>())).select((cluster_join_otps::cluster_id, incident_metric_snapshots::id)); } // cluster_join_otps x incident_metric_snapshots
fn pair_261() { let _ = cluster_join_otps::table.inner_join(incidents::table.on(true.into_sql::<Bool>())).select((cluster_join_otps::cluster_id, incidents::id)); } // cluster_join_otps x incidents
fn pair_262() { let _ = cluster_join_otps::table.inner_join(licenses::table.on(true.into_sql::<Bool>())).select((cluster_join_otps::cluster_id, licenses::id)); } // cluster_join_otps x licenses
fn pair_263() { let _ = cluster_join_otps::table.inner_join(mcp_token_grants::table.on(true.into_sql::<Bool>())).select((cluster_join_otps::cluster_id, mcp_token_grants::token_id)); } // cluster_join_otps x mcp_token_grants
fn pair_264() { let _ = cluster_join_otps::table.inner_join(mcp_tokens::table.on(true.into_sql::<Bool>())).select((cluster_join_otps::cluster_id, mcp_tokens::id)); } // cluster_join_otps x mcp_tokens
fn pair_265() { let _ = cluster_join_otps::table.inner_join(metric_maintenance_state::table.on(true.into_sql::<Bool>())).select((cluster_join_otps::cluster_id, metric_maintenance_state::name)); } // cluster_join_otps x metric_maintenance_state
fn pair_266() { let _ = cluster_join_otps::table.inner_join(metric_samples::table.on(true.into_sql::<Bool>())).select((cluster_join_otps::cluster_id, metric_samples::server_id)); } // cluster_join_otps x metric_samples
fn pair_267() { let _ = cluster_join_otps::table.inner_join(metric_samples_1m::table.on(true.into_sql::<Bool>())).select((cluster_join_otps::cluster_id, metric_samples_1m::bucket)); } // cluster_join_otps x metric_samples_1m
fn pair_268() { let _ = cluster_join_otps::table.inner_join(notification_channels::table.on(true.into_sql::<Bool>())).select((cluster_join_otps::cluster_id, notification_channels::id)); } // cluster_join_otps x notification_channels
fn pair_269() { let _ = cluster_join_otps::table.inner_join(notification_dead_letters::table.on(true.into_sql::<Bool>())).select((cluster_join_otps::cluster_id, notification_dead_letters::id)); } // cluster_join_otps x notification_dead_letters
fn pair_270() { let _ = cluster_join_otps::table.inner_join(notification_deliveries::table.on(true.into_sql::<Bool>())).select((cluster_join_otps::cluster_id, notification_deliveries::id)); } // cluster_join_otps x notification_deliveries
fn pair_271() { let _ = cluster_join_otps::table.inner_join(notification_policy_clusters::table.on(true.into_sql::<Bool>())).select((cluster_join_otps::cluster_id, notification_policy_clusters::cluster_id)); } // cluster_join_otps x notification_policy_clusters
fn pair_272() { let _ = cluster_join_otps::table.inner_join(notification_policy_log::table.on(true.into_sql::<Bool>())).select((cluster_join_otps::cluster_id, notification_policy_log::id)); } // cluster_join_otps x notification_policy_log
fn pair_273() { let _ = cluster_join_otps::table.inner_join(notification_policy_outbox::table.on(true.into_sql::<Bool>())).select((cluster_join_otps::cluster_id, notification_policy_outbox::id)); } // cluster_join_otps x notification_policy_outbox
fn pair_274() { let _ = cluster_join_otps::table.inner_join(notification_policy_rows::table.on(true.into_sql::<Bool>())).select((cluster_join_otps::cluster_id, notification_policy_rows::cluster_id)); } // cluster_join_otps x notification_policy_rows
fn pair_275() { let _ = cluster_join_otps::table.inner_join(otps::table.on(true.into_sql::<Bool>())).select((cluster_join_otps::cluster_id, otps::otp_type)); } // cluster_join_otps x otps
fn pair_276() { let _ = cluster_join_otps::table.inner_join(process_favorites::table.on(true.into_sql::<Bool>())).select((cluster_join_otps::cluster_id, process_favorites::id)); } // cluster_join_otps x process_favorites
fn pair_277() { let _ = cluster_join_otps::table.inner_join(refresh_tokens::table.on(true.into_sql::<Bool>())).select((cluster_join_otps::cluster_id, refresh_tokens::token)); } // cluster_join_otps x refresh_tokens
fn pair_278() { let _ = cluster_join_otps::table.inner_join(revoked_agent_certs::table.on(true.into_sql::<Bool>())).select((cluster_join_otps::cluster_id, revoked_agent_certs::serial_hex)); } // cluster_join_otps x revoked_agent_certs
fn pair_279() { let _ = cluster_join_otps::table.inner_join(server_license_assignments::table.on(true.into_sql::<Bool>())).select((cluster_join_otps::cluster_id, server_license_assignments::id)); } // cluster_join_otps x server_license_assignments
fn pair_280() { let _ = cluster_join_otps::table.inner_join(server_mcp_settings::table.on(true.into_sql::<Bool>())).select((cluster_join_otps::cluster_id, server_mcp_settings::server_id)); } // cluster_join_otps x server_mcp_settings
fn pair_281() { let _ = cluster_join_otps::table.inner_join(server_reconnect_otps::table.on(true.into_sql::<Bool>())).select((cluster_join_otps::cluster_id, server_reconnect_otps::server_id)); } // cluster_join_otps x server_reconnect_otps
fn pair_282() { let _ = cluster_join_otps::table.inner_join(servers::table.on(true.into_sql::<Bool>())).select((cluster_join_otps::cluster_id, servers::id)); } // cluster_join_otps x servers
fn pair_283() { let _ = cluster_join_otps::table.inner_join(telegram_link_tokens::table.on(true.into_sql::<Bool>())).select((cluster_join_otps::cluster_id, telegram_link_tokens::id)); } // cluster_join_otps x telegram_link_tokens
fn pair_284() { let _ = cluster_members::table.inner_join(clusters::table.on(true.into_sql::<Bool>())).select((cluster_members::cluster_id, clusters::id)); } // cluster_members x clusters
fn pair_285() { let _ = cluster_members::table.inner_join(email_verification_daily_total::table.on(true.into_sql::<Bool>())).select((cluster_members::cluster_id, email_verification_daily_total::day_start)); } // cluster_members x email_verification_daily_total
fn pair_286() { let _ = cluster_members::table.inner_join(email_verification_sends::table.on(true.into_sql::<Bool>())).select((cluster_members::cluster_id, email_verification_sends::address_hash)); } // cluster_members x email_verification_sends
fn pair_287() { let _ = cluster_members::table.inner_join(email_verification_user_sends::table.on(true.into_sql::<Bool>())).select((cluster_members::cluster_id, email_verification_user_sends::user_id)); } // cluster_members x email_verification_user_sends
fn pair_288() { let _ = cluster_members::table.inner_join(geo_blocks::table.on(true.into_sql::<Bool>())).select((cluster_members::cluster_id, geo_blocks::id)); } // cluster_members x geo_blocks
fn pair_289() { let _ = cluster_members::table.inner_join(global_geo_blocks::table.on(true.into_sql::<Bool>())).select((cluster_members::cluster_id, global_geo_blocks::id)); } // cluster_members x global_geo_blocks
fn pair_290() { let _ = cluster_members::table.inner_join(incident_events::table.on(true.into_sql::<Bool>())).select((cluster_members::cluster_id, incident_events::id)); } // cluster_members x incident_events
fn pair_291() { let _ = cluster_members::table.inner_join(incident_metric_snapshots::table.on(true.into_sql::<Bool>())).select((cluster_members::cluster_id, incident_metric_snapshots::id)); } // cluster_members x incident_metric_snapshots
fn pair_292() { let _ = cluster_members::table.inner_join(incidents::table.on(true.into_sql::<Bool>())).select((cluster_members::cluster_id, incidents::id)); } // cluster_members x incidents
fn pair_293() { let _ = cluster_members::table.inner_join(licenses::table.on(true.into_sql::<Bool>())).select((cluster_members::cluster_id, licenses::id)); } // cluster_members x licenses
fn pair_294() { let _ = cluster_members::table.inner_join(mcp_token_grants::table.on(true.into_sql::<Bool>())).select((cluster_members::cluster_id, mcp_token_grants::token_id)); } // cluster_members x mcp_token_grants
fn pair_295() { let _ = cluster_members::table.inner_join(mcp_tokens::table.on(true.into_sql::<Bool>())).select((cluster_members::cluster_id, mcp_tokens::id)); } // cluster_members x mcp_tokens
fn pair_296() { let _ = cluster_members::table.inner_join(metric_maintenance_state::table.on(true.into_sql::<Bool>())).select((cluster_members::cluster_id, metric_maintenance_state::name)); } // cluster_members x metric_maintenance_state
fn pair_297() { let _ = cluster_members::table.inner_join(metric_samples::table.on(true.into_sql::<Bool>())).select((cluster_members::cluster_id, metric_samples::server_id)); } // cluster_members x metric_samples
fn pair_298() { let _ = cluster_members::table.inner_join(metric_samples_1m::table.on(true.into_sql::<Bool>())).select((cluster_members::cluster_id, metric_samples_1m::bucket)); } // cluster_members x metric_samples_1m
fn pair_299() { let _ = cluster_members::table.inner_join(notification_channels::table.on(true.into_sql::<Bool>())).select((cluster_members::cluster_id, notification_channels::id)); } // cluster_members x notification_channels
fn pair_300() { let _ = cluster_members::table.inner_join(notification_dead_letters::table.on(true.into_sql::<Bool>())).select((cluster_members::cluster_id, notification_dead_letters::id)); } // cluster_members x notification_dead_letters
fn pair_301() { let _ = cluster_members::table.inner_join(notification_deliveries::table.on(true.into_sql::<Bool>())).select((cluster_members::cluster_id, notification_deliveries::id)); } // cluster_members x notification_deliveries
fn pair_302() { let _ = cluster_members::table.inner_join(notification_policy_clusters::table.on(true.into_sql::<Bool>())).select((cluster_members::cluster_id, notification_policy_clusters::cluster_id)); } // cluster_members x notification_policy_clusters
fn pair_303() { let _ = cluster_members::table.inner_join(notification_policy_log::table.on(true.into_sql::<Bool>())).select((cluster_members::cluster_id, notification_policy_log::id)); } // cluster_members x notification_policy_log
fn pair_304() { let _ = cluster_members::table.inner_join(notification_policy_outbox::table.on(true.into_sql::<Bool>())).select((cluster_members::cluster_id, notification_policy_outbox::id)); } // cluster_members x notification_policy_outbox
fn pair_305() { let _ = cluster_members::table.inner_join(notification_policy_rows::table.on(true.into_sql::<Bool>())).select((cluster_members::cluster_id, notification_policy_rows::cluster_id)); } // cluster_members x notification_policy_rows
fn pair_306() { let _ = cluster_members::table.inner_join(otps::table.on(true.into_sql::<Bool>())).select((cluster_members::cluster_id, otps::otp_type)); } // cluster_members x otps
fn pair_307() { let _ = cluster_members::table.inner_join(process_favorites::table.on(true.into_sql::<Bool>())).select((cluster_members::cluster_id, process_favorites::id)); } // cluster_members x process_favorites
fn pair_308() { let _ = cluster_members::table.inner_join(refresh_tokens::table.on(true.into_sql::<Bool>())).select((cluster_members::cluster_id, refresh_tokens::token)); } // cluster_members x refresh_tokens
fn pair_309() { let _ = cluster_members::table.inner_join(revoked_agent_certs::table.on(true.into_sql::<Bool>())).select((cluster_members::cluster_id, revoked_agent_certs::serial_hex)); } // cluster_members x revoked_agent_certs
fn pair_310() { let _ = cluster_members::table.inner_join(server_license_assignments::table.on(true.into_sql::<Bool>())).select((cluster_members::cluster_id, server_license_assignments::id)); } // cluster_members x server_license_assignments
fn pair_311() { let _ = cluster_members::table.inner_join(server_mcp_settings::table.on(true.into_sql::<Bool>())).select((cluster_members::cluster_id, server_mcp_settings::server_id)); } // cluster_members x server_mcp_settings
fn pair_312() { let _ = cluster_members::table.inner_join(server_reconnect_otps::table.on(true.into_sql::<Bool>())).select((cluster_members::cluster_id, server_reconnect_otps::server_id)); } // cluster_members x server_reconnect_otps
fn pair_313() { let _ = cluster_members::table.inner_join(servers::table.on(true.into_sql::<Bool>())).select((cluster_members::cluster_id, servers::id)); } // cluster_members x servers
fn pair_314() { let _ = cluster_members::table.inner_join(telegram_link_tokens::table.on(true.into_sql::<Bool>())).select((cluster_members::cluster_id, telegram_link_tokens::id)); } // cluster_members x telegram_link_tokens
fn pair_315() { let _ = clusters::table.inner_join(email_verification_daily_total::table.on(true.into_sql::<Bool>())).select((clusters::id, email_verification_daily_total::day_start)); } // clusters x email_verification_daily_total
fn pair_316() { let _ = clusters::table.inner_join(email_verification_sends::table.on(true.into_sql::<Bool>())).select((clusters::id, email_verification_sends::address_hash)); } // clusters x email_verification_sends
fn pair_317() { let _ = clusters::table.inner_join(email_verification_user_sends::table.on(true.into_sql::<Bool>())).select((clusters::id, email_verification_user_sends::user_id)); } // clusters x email_verification_user_sends
fn pair_318() { let _ = clusters::table.inner_join(geo_blocks::table.on(true.into_sql::<Bool>())).select((clusters::id, geo_blocks::id)); } // clusters x geo_blocks
fn pair_319() { let _ = clusters::table.inner_join(global_geo_blocks::table.on(true.into_sql::<Bool>())).select((clusters::id, global_geo_blocks::id)); } // clusters x global_geo_blocks
fn pair_320() { let _ = clusters::table.inner_join(incident_events::table.on(true.into_sql::<Bool>())).select((clusters::id, incident_events::id)); } // clusters x incident_events
fn pair_321() { let _ = clusters::table.inner_join(incident_metric_snapshots::table.on(true.into_sql::<Bool>())).select((clusters::id, incident_metric_snapshots::id)); } // clusters x incident_metric_snapshots
fn pair_322() { let _ = clusters::table.inner_join(incidents::table.on(true.into_sql::<Bool>())).select((clusters::id, incidents::id)); } // clusters x incidents
fn pair_323() { let _ = clusters::table.inner_join(licenses::table.on(true.into_sql::<Bool>())).select((clusters::id, licenses::id)); } // clusters x licenses
fn pair_324() { let _ = clusters::table.inner_join(mcp_token_grants::table.on(true.into_sql::<Bool>())).select((clusters::id, mcp_token_grants::token_id)); } // clusters x mcp_token_grants
fn pair_325() { let _ = clusters::table.inner_join(mcp_tokens::table.on(true.into_sql::<Bool>())).select((clusters::id, mcp_tokens::id)); } // clusters x mcp_tokens
fn pair_326() { let _ = clusters::table.inner_join(metric_maintenance_state::table.on(true.into_sql::<Bool>())).select((clusters::id, metric_maintenance_state::name)); } // clusters x metric_maintenance_state
fn pair_327() { let _ = clusters::table.inner_join(metric_samples::table.on(true.into_sql::<Bool>())).select((clusters::id, metric_samples::server_id)); } // clusters x metric_samples
fn pair_328() { let _ = clusters::table.inner_join(metric_samples_1m::table.on(true.into_sql::<Bool>())).select((clusters::id, metric_samples_1m::bucket)); } // clusters x metric_samples_1m
fn pair_329() { let _ = clusters::table.inner_join(notification_channels::table.on(true.into_sql::<Bool>())).select((clusters::id, notification_channels::id)); } // clusters x notification_channels
fn pair_330() { let _ = clusters::table.inner_join(notification_dead_letters::table.on(true.into_sql::<Bool>())).select((clusters::id, notification_dead_letters::id)); } // clusters x notification_dead_letters
fn pair_331() { let _ = clusters::table.inner_join(notification_deliveries::table.on(true.into_sql::<Bool>())).select((clusters::id, notification_deliveries::id)); } // clusters x notification_deliveries
fn pair_332() { let _ = clusters::table.inner_join(notification_policy_clusters::table.on(true.into_sql::<Bool>())).select((clusters::id, notification_policy_clusters::cluster_id)); } // clusters x notification_policy_clusters
fn pair_333() { let _ = clusters::table.inner_join(notification_policy_log::table.on(true.into_sql::<Bool>())).select((clusters::id, notification_policy_log::id)); } // clusters x notification_policy_log
fn pair_334() { let _ = clusters::table.inner_join(notification_policy_outbox::table.on(true.into_sql::<Bool>())).select((clusters::id, notification_policy_outbox::id)); } // clusters x notification_policy_outbox
fn pair_335() { let _ = clusters::table.inner_join(notification_policy_rows::table.on(true.into_sql::<Bool>())).select((clusters::id, notification_policy_rows::cluster_id)); } // clusters x notification_policy_rows
fn pair_336() { let _ = clusters::table.inner_join(otps::table.on(true.into_sql::<Bool>())).select((clusters::id, otps::otp_type)); } // clusters x otps
fn pair_337() { let _ = clusters::table.inner_join(process_favorites::table.on(true.into_sql::<Bool>())).select((clusters::id, process_favorites::id)); } // clusters x process_favorites
fn pair_338() { let _ = clusters::table.inner_join(refresh_tokens::table.on(true.into_sql::<Bool>())).select((clusters::id, refresh_tokens::token)); } // clusters x refresh_tokens
fn pair_339() { let _ = clusters::table.inner_join(revoked_agent_certs::table.on(true.into_sql::<Bool>())).select((clusters::id, revoked_agent_certs::serial_hex)); } // clusters x revoked_agent_certs
fn pair_340() { let _ = clusters::table.inner_join(server_license_assignments::table.on(true.into_sql::<Bool>())).select((clusters::id, server_license_assignments::id)); } // clusters x server_license_assignments
fn pair_341() { let _ = clusters::table.inner_join(server_mcp_settings::table.on(true.into_sql::<Bool>())).select((clusters::id, server_mcp_settings::server_id)); } // clusters x server_mcp_settings
fn pair_342() { let _ = clusters::table.inner_join(server_reconnect_otps::table.on(true.into_sql::<Bool>())).select((clusters::id, server_reconnect_otps::server_id)); } // clusters x server_reconnect_otps
fn pair_343() { let _ = clusters::table.inner_join(servers::table.on(true.into_sql::<Bool>())).select((clusters::id, servers::id)); } // clusters x servers
fn pair_344() { let _ = clusters::table.inner_join(telegram_link_tokens::table.on(true.into_sql::<Bool>())).select((clusters::id, telegram_link_tokens::id)); } // clusters x telegram_link_tokens
fn pair_345() { let _ = email_verification_daily_total::table.inner_join(email_verification_sends::table.on(true.into_sql::<Bool>())).select((email_verification_daily_total::day_start, email_verification_sends::address_hash)); } // email_verification_daily_total x email_verification_sends
fn pair_346() { let _ = email_verification_daily_total::table.inner_join(email_verification_user_sends::table.on(true.into_sql::<Bool>())).select((email_verification_daily_total::day_start, email_verification_user_sends::user_id)); } // email_verification_daily_total x email_verification_user_sends
fn pair_347() { let _ = email_verification_daily_total::table.inner_join(geo_blocks::table.on(true.into_sql::<Bool>())).select((email_verification_daily_total::day_start, geo_blocks::id)); } // email_verification_daily_total x geo_blocks
fn pair_348() { let _ = email_verification_daily_total::table.inner_join(global_geo_blocks::table.on(true.into_sql::<Bool>())).select((email_verification_daily_total::day_start, global_geo_blocks::id)); } // email_verification_daily_total x global_geo_blocks
fn pair_349() { let _ = email_verification_daily_total::table.inner_join(incident_events::table.on(true.into_sql::<Bool>())).select((email_verification_daily_total::day_start, incident_events::id)); } // email_verification_daily_total x incident_events
fn pair_350() { let _ = email_verification_daily_total::table.inner_join(incident_metric_snapshots::table.on(true.into_sql::<Bool>())).select((email_verification_daily_total::day_start, incident_metric_snapshots::id)); } // email_verification_daily_total x incident_metric_snapshots
fn pair_351() { let _ = email_verification_daily_total::table.inner_join(incidents::table.on(true.into_sql::<Bool>())).select((email_verification_daily_total::day_start, incidents::id)); } // email_verification_daily_total x incidents
fn pair_352() { let _ = email_verification_daily_total::table.inner_join(licenses::table.on(true.into_sql::<Bool>())).select((email_verification_daily_total::day_start, licenses::id)); } // email_verification_daily_total x licenses
fn pair_353() { let _ = email_verification_daily_total::table.inner_join(mcp_token_grants::table.on(true.into_sql::<Bool>())).select((email_verification_daily_total::day_start, mcp_token_grants::token_id)); } // email_verification_daily_total x mcp_token_grants
fn pair_354() { let _ = email_verification_daily_total::table.inner_join(mcp_tokens::table.on(true.into_sql::<Bool>())).select((email_verification_daily_total::day_start, mcp_tokens::id)); } // email_verification_daily_total x mcp_tokens
fn pair_355() { let _ = email_verification_daily_total::table.inner_join(metric_maintenance_state::table.on(true.into_sql::<Bool>())).select((email_verification_daily_total::day_start, metric_maintenance_state::name)); } // email_verification_daily_total x metric_maintenance_state
fn pair_356() { let _ = email_verification_daily_total::table.inner_join(metric_samples::table.on(true.into_sql::<Bool>())).select((email_verification_daily_total::day_start, metric_samples::server_id)); } // email_verification_daily_total x metric_samples
fn pair_357() { let _ = email_verification_daily_total::table.inner_join(metric_samples_1m::table.on(true.into_sql::<Bool>())).select((email_verification_daily_total::day_start, metric_samples_1m::bucket)); } // email_verification_daily_total x metric_samples_1m
fn pair_358() { let _ = email_verification_daily_total::table.inner_join(notification_channels::table.on(true.into_sql::<Bool>())).select((email_verification_daily_total::day_start, notification_channels::id)); } // email_verification_daily_total x notification_channels
fn pair_359() { let _ = email_verification_daily_total::table.inner_join(notification_dead_letters::table.on(true.into_sql::<Bool>())).select((email_verification_daily_total::day_start, notification_dead_letters::id)); } // email_verification_daily_total x notification_dead_letters
fn pair_360() { let _ = email_verification_daily_total::table.inner_join(notification_deliveries::table.on(true.into_sql::<Bool>())).select((email_verification_daily_total::day_start, notification_deliveries::id)); } // email_verification_daily_total x notification_deliveries
fn pair_361() { let _ = email_verification_daily_total::table.inner_join(notification_policy_clusters::table.on(true.into_sql::<Bool>())).select((email_verification_daily_total::day_start, notification_policy_clusters::cluster_id)); } // email_verification_daily_total x notification_policy_clusters
fn pair_362() { let _ = email_verification_daily_total::table.inner_join(notification_policy_log::table.on(true.into_sql::<Bool>())).select((email_verification_daily_total::day_start, notification_policy_log::id)); } // email_verification_daily_total x notification_policy_log
fn pair_363() { let _ = email_verification_daily_total::table.inner_join(notification_policy_outbox::table.on(true.into_sql::<Bool>())).select((email_verification_daily_total::day_start, notification_policy_outbox::id)); } // email_verification_daily_total x notification_policy_outbox
fn pair_364() { let _ = email_verification_daily_total::table.inner_join(notification_policy_rows::table.on(true.into_sql::<Bool>())).select((email_verification_daily_total::day_start, notification_policy_rows::cluster_id)); } // email_verification_daily_total x notification_policy_rows
fn pair_365() { let _ = email_verification_daily_total::table.inner_join(otps::table.on(true.into_sql::<Bool>())).select((email_verification_daily_total::day_start, otps::otp_type)); } // email_verification_daily_total x otps
fn pair_366() { let _ = email_verification_daily_total::table.inner_join(process_favorites::table.on(true.into_sql::<Bool>())).select((email_verification_daily_total::day_start, process_favorites::id)); } // email_verification_daily_total x process_favorites
fn pair_367() { let _ = email_verification_daily_total::table.inner_join(refresh_tokens::table.on(true.into_sql::<Bool>())).select((email_verification_daily_total::day_start, refresh_tokens::token)); } // email_verification_daily_total x refresh_tokens
fn pair_368() { let _ = email_verification_daily_total::table.inner_join(revoked_agent_certs::table.on(true.into_sql::<Bool>())).select((email_verification_daily_total::day_start, revoked_agent_certs::serial_hex)); } // email_verification_daily_total x revoked_agent_certs
fn pair_369() { let _ = email_verification_daily_total::table.inner_join(server_license_assignments::table.on(true.into_sql::<Bool>())).select((email_verification_daily_total::day_start, server_license_assignments::id)); } // email_verification_daily_total x server_license_assignments
fn pair_370() { let _ = email_verification_daily_total::table.inner_join(server_mcp_settings::table.on(true.into_sql::<Bool>())).select((email_verification_daily_total::day_start, server_mcp_settings::server_id)); } // email_verification_daily_total x server_mcp_settings
fn pair_371() { let _ = email_verification_daily_total::table.inner_join(server_reconnect_otps::table.on(true.into_sql::<Bool>())).select((email_verification_daily_total::day_start, server_reconnect_otps::server_id)); } // email_verification_daily_total x server_reconnect_otps
fn pair_372() { let _ = email_verification_daily_total::table.inner_join(servers::table.on(true.into_sql::<Bool>())).select((email_verification_daily_total::day_start, servers::id)); } // email_verification_daily_total x servers
fn pair_373() { let _ = email_verification_daily_total::table.inner_join(telegram_link_tokens::table.on(true.into_sql::<Bool>())).select((email_verification_daily_total::day_start, telegram_link_tokens::id)); } // email_verification_daily_total x telegram_link_tokens
fn pair_374() { let _ = email_verification_sends::table.inner_join(email_verification_user_sends::table.on(true.into_sql::<Bool>())).select((email_verification_sends::address_hash, email_verification_user_sends::user_id)); } // email_verification_sends x email_verification_user_sends
fn pair_375() { let _ = email_verification_sends::table.inner_join(geo_blocks::table.on(true.into_sql::<Bool>())).select((email_verification_sends::address_hash, geo_blocks::id)); } // email_verification_sends x geo_blocks
fn pair_376() { let _ = email_verification_sends::table.inner_join(global_geo_blocks::table.on(true.into_sql::<Bool>())).select((email_verification_sends::address_hash, global_geo_blocks::id)); } // email_verification_sends x global_geo_blocks
fn pair_377() { let _ = email_verification_sends::table.inner_join(incident_events::table.on(true.into_sql::<Bool>())).select((email_verification_sends::address_hash, incident_events::id)); } // email_verification_sends x incident_events
fn pair_378() { let _ = email_verification_sends::table.inner_join(incident_metric_snapshots::table.on(true.into_sql::<Bool>())).select((email_verification_sends::address_hash, incident_metric_snapshots::id)); } // email_verification_sends x incident_metric_snapshots
fn pair_379() { let _ = email_verification_sends::table.inner_join(incidents::table.on(true.into_sql::<Bool>())).select((email_verification_sends::address_hash, incidents::id)); } // email_verification_sends x incidents
fn pair_380() { let _ = email_verification_sends::table.inner_join(licenses::table.on(true.into_sql::<Bool>())).select((email_verification_sends::address_hash, licenses::id)); } // email_verification_sends x licenses
fn pair_381() { let _ = email_verification_sends::table.inner_join(mcp_token_grants::table.on(true.into_sql::<Bool>())).select((email_verification_sends::address_hash, mcp_token_grants::token_id)); } // email_verification_sends x mcp_token_grants
fn pair_382() { let _ = email_verification_sends::table.inner_join(mcp_tokens::table.on(true.into_sql::<Bool>())).select((email_verification_sends::address_hash, mcp_tokens::id)); } // email_verification_sends x mcp_tokens
fn pair_383() { let _ = email_verification_sends::table.inner_join(metric_maintenance_state::table.on(true.into_sql::<Bool>())).select((email_verification_sends::address_hash, metric_maintenance_state::name)); } // email_verification_sends x metric_maintenance_state
fn pair_384() { let _ = email_verification_sends::table.inner_join(metric_samples::table.on(true.into_sql::<Bool>())).select((email_verification_sends::address_hash, metric_samples::server_id)); } // email_verification_sends x metric_samples
fn pair_385() { let _ = email_verification_sends::table.inner_join(metric_samples_1m::table.on(true.into_sql::<Bool>())).select((email_verification_sends::address_hash, metric_samples_1m::bucket)); } // email_verification_sends x metric_samples_1m
fn pair_386() { let _ = email_verification_sends::table.inner_join(notification_channels::table.on(true.into_sql::<Bool>())).select((email_verification_sends::address_hash, notification_channels::id)); } // email_verification_sends x notification_channels
fn pair_387() { let _ = email_verification_sends::table.inner_join(notification_dead_letters::table.on(true.into_sql::<Bool>())).select((email_verification_sends::address_hash, notification_dead_letters::id)); } // email_verification_sends x notification_dead_letters
fn pair_388() { let _ = email_verification_sends::table.inner_join(notification_deliveries::table.on(true.into_sql::<Bool>())).select((email_verification_sends::address_hash, notification_deliveries::id)); } // email_verification_sends x notification_deliveries
fn pair_389() { let _ = email_verification_sends::table.inner_join(notification_policy_clusters::table.on(true.into_sql::<Bool>())).select((email_verification_sends::address_hash, notification_policy_clusters::cluster_id)); } // email_verification_sends x notification_policy_clusters
fn pair_390() { let _ = email_verification_sends::table.inner_join(notification_policy_log::table.on(true.into_sql::<Bool>())).select((email_verification_sends::address_hash, notification_policy_log::id)); } // email_verification_sends x notification_policy_log
fn pair_391() { let _ = email_verification_sends::table.inner_join(notification_policy_outbox::table.on(true.into_sql::<Bool>())).select((email_verification_sends::address_hash, notification_policy_outbox::id)); } // email_verification_sends x notification_policy_outbox
fn pair_392() { let _ = email_verification_sends::table.inner_join(notification_policy_rows::table.on(true.into_sql::<Bool>())).select((email_verification_sends::address_hash, notification_policy_rows::cluster_id)); } // email_verification_sends x notification_policy_rows
fn pair_393() { let _ = email_verification_sends::table.inner_join(otps::table.on(true.into_sql::<Bool>())).select((email_verification_sends::address_hash, otps::otp_type)); } // email_verification_sends x otps
fn pair_394() { let _ = email_verification_sends::table.inner_join(process_favorites::table.on(true.into_sql::<Bool>())).select((email_verification_sends::address_hash, process_favorites::id)); } // email_verification_sends x process_favorites
fn pair_395() { let _ = email_verification_sends::table.inner_join(refresh_tokens::table.on(true.into_sql::<Bool>())).select((email_verification_sends::address_hash, refresh_tokens::token)); } // email_verification_sends x refresh_tokens
fn pair_396() { let _ = email_verification_sends::table.inner_join(revoked_agent_certs::table.on(true.into_sql::<Bool>())).select((email_verification_sends::address_hash, revoked_agent_certs::serial_hex)); } // email_verification_sends x revoked_agent_certs
fn pair_397() { let _ = email_verification_sends::table.inner_join(server_license_assignments::table.on(true.into_sql::<Bool>())).select((email_verification_sends::address_hash, server_license_assignments::id)); } // email_verification_sends x server_license_assignments
fn pair_398() { let _ = email_verification_sends::table.inner_join(server_mcp_settings::table.on(true.into_sql::<Bool>())).select((email_verification_sends::address_hash, server_mcp_settings::server_id)); } // email_verification_sends x server_mcp_settings
fn pair_399() { let _ = email_verification_sends::table.inner_join(server_reconnect_otps::table.on(true.into_sql::<Bool>())).select((email_verification_sends::address_hash, server_reconnect_otps::server_id)); } // email_verification_sends x server_reconnect_otps
fn pair_400() { let _ = email_verification_sends::table.inner_join(servers::table.on(true.into_sql::<Bool>())).select((email_verification_sends::address_hash, servers::id)); } // email_verification_sends x servers
fn pair_401() { let _ = email_verification_sends::table.inner_join(telegram_link_tokens::table.on(true.into_sql::<Bool>())).select((email_verification_sends::address_hash, telegram_link_tokens::id)); } // email_verification_sends x telegram_link_tokens
fn pair_402() { let _ = email_verification_user_sends::table.inner_join(geo_blocks::table.on(true.into_sql::<Bool>())).select((email_verification_user_sends::user_id, geo_blocks::id)); } // email_verification_user_sends x geo_blocks
fn pair_403() { let _ = email_verification_user_sends::table.inner_join(global_geo_blocks::table.on(true.into_sql::<Bool>())).select((email_verification_user_sends::user_id, global_geo_blocks::id)); } // email_verification_user_sends x global_geo_blocks
fn pair_404() { let _ = email_verification_user_sends::table.inner_join(incident_events::table.on(true.into_sql::<Bool>())).select((email_verification_user_sends::user_id, incident_events::id)); } // email_verification_user_sends x incident_events
fn pair_405() { let _ = email_verification_user_sends::table.inner_join(incident_metric_snapshots::table.on(true.into_sql::<Bool>())).select((email_verification_user_sends::user_id, incident_metric_snapshots::id)); } // email_verification_user_sends x incident_metric_snapshots
fn pair_406() { let _ = email_verification_user_sends::table.inner_join(incidents::table.on(true.into_sql::<Bool>())).select((email_verification_user_sends::user_id, incidents::id)); } // email_verification_user_sends x incidents
fn pair_407() { let _ = email_verification_user_sends::table.inner_join(licenses::table.on(true.into_sql::<Bool>())).select((email_verification_user_sends::user_id, licenses::id)); } // email_verification_user_sends x licenses
fn pair_408() { let _ = email_verification_user_sends::table.inner_join(mcp_token_grants::table.on(true.into_sql::<Bool>())).select((email_verification_user_sends::user_id, mcp_token_grants::token_id)); } // email_verification_user_sends x mcp_token_grants
fn pair_409() { let _ = email_verification_user_sends::table.inner_join(mcp_tokens::table.on(true.into_sql::<Bool>())).select((email_verification_user_sends::user_id, mcp_tokens::id)); } // email_verification_user_sends x mcp_tokens
fn pair_410() { let _ = email_verification_user_sends::table.inner_join(metric_maintenance_state::table.on(true.into_sql::<Bool>())).select((email_verification_user_sends::user_id, metric_maintenance_state::name)); } // email_verification_user_sends x metric_maintenance_state
fn pair_411() { let _ = email_verification_user_sends::table.inner_join(metric_samples::table.on(true.into_sql::<Bool>())).select((email_verification_user_sends::user_id, metric_samples::server_id)); } // email_verification_user_sends x metric_samples
fn pair_412() { let _ = email_verification_user_sends::table.inner_join(metric_samples_1m::table.on(true.into_sql::<Bool>())).select((email_verification_user_sends::user_id, metric_samples_1m::bucket)); } // email_verification_user_sends x metric_samples_1m
fn pair_413() { let _ = email_verification_user_sends::table.inner_join(notification_channels::table.on(true.into_sql::<Bool>())).select((email_verification_user_sends::user_id, notification_channels::id)); } // email_verification_user_sends x notification_channels
fn pair_414() { let _ = email_verification_user_sends::table.inner_join(notification_dead_letters::table.on(true.into_sql::<Bool>())).select((email_verification_user_sends::user_id, notification_dead_letters::id)); } // email_verification_user_sends x notification_dead_letters
fn pair_415() { let _ = email_verification_user_sends::table.inner_join(notification_deliveries::table.on(true.into_sql::<Bool>())).select((email_verification_user_sends::user_id, notification_deliveries::id)); } // email_verification_user_sends x notification_deliveries
fn pair_416() { let _ = email_verification_user_sends::table.inner_join(notification_policy_clusters::table.on(true.into_sql::<Bool>())).select((email_verification_user_sends::user_id, notification_policy_clusters::cluster_id)); } // email_verification_user_sends x notification_policy_clusters
fn pair_417() { let _ = email_verification_user_sends::table.inner_join(notification_policy_log::table.on(true.into_sql::<Bool>())).select((email_verification_user_sends::user_id, notification_policy_log::id)); } // email_verification_user_sends x notification_policy_log
fn pair_418() { let _ = email_verification_user_sends::table.inner_join(notification_policy_outbox::table.on(true.into_sql::<Bool>())).select((email_verification_user_sends::user_id, notification_policy_outbox::id)); } // email_verification_user_sends x notification_policy_outbox
fn pair_419() { let _ = email_verification_user_sends::table.inner_join(notification_policy_rows::table.on(true.into_sql::<Bool>())).select((email_verification_user_sends::user_id, notification_policy_rows::cluster_id)); } // email_verification_user_sends x notification_policy_rows
fn pair_420() { let _ = email_verification_user_sends::table.inner_join(otps::table.on(true.into_sql::<Bool>())).select((email_verification_user_sends::user_id, otps::otp_type)); } // email_verification_user_sends x otps
fn pair_421() { let _ = email_verification_user_sends::table.inner_join(process_favorites::table.on(true.into_sql::<Bool>())).select((email_verification_user_sends::user_id, process_favorites::id)); } // email_verification_user_sends x process_favorites
fn pair_422() { let _ = email_verification_user_sends::table.inner_join(refresh_tokens::table.on(true.into_sql::<Bool>())).select((email_verification_user_sends::user_id, refresh_tokens::token)); } // email_verification_user_sends x refresh_tokens
fn pair_423() { let _ = email_verification_user_sends::table.inner_join(revoked_agent_certs::table.on(true.into_sql::<Bool>())).select((email_verification_user_sends::user_id, revoked_agent_certs::serial_hex)); } // email_verification_user_sends x revoked_agent_certs
fn pair_424() { let _ = email_verification_user_sends::table.inner_join(server_license_assignments::table.on(true.into_sql::<Bool>())).select((email_verification_user_sends::user_id, server_license_assignments::id)); } // email_verification_user_sends x server_license_assignments
fn pair_425() { let _ = email_verification_user_sends::table.inner_join(server_mcp_settings::table.on(true.into_sql::<Bool>())).select((email_verification_user_sends::user_id, server_mcp_settings::server_id)); } // email_verification_user_sends x server_mcp_settings
fn pair_426() { let _ = email_verification_user_sends::table.inner_join(server_reconnect_otps::table.on(true.into_sql::<Bool>())).select((email_verification_user_sends::user_id, server_reconnect_otps::server_id)); } // email_verification_user_sends x server_reconnect_otps
fn pair_427() { let _ = email_verification_user_sends::table.inner_join(servers::table.on(true.into_sql::<Bool>())).select((email_verification_user_sends::user_id, servers::id)); } // email_verification_user_sends x servers
fn pair_428() { let _ = email_verification_user_sends::table.inner_join(telegram_link_tokens::table.on(true.into_sql::<Bool>())).select((email_verification_user_sends::user_id, telegram_link_tokens::id)); } // email_verification_user_sends x telegram_link_tokens
fn pair_429() { let _ = geo_blocks::table.inner_join(global_geo_blocks::table.on(true.into_sql::<Bool>())).select((geo_blocks::id, global_geo_blocks::id)); } // geo_blocks x global_geo_blocks
fn pair_430() { let _ = geo_blocks::table.inner_join(incident_events::table.on(true.into_sql::<Bool>())).select((geo_blocks::id, incident_events::id)); } // geo_blocks x incident_events
fn pair_431() { let _ = geo_blocks::table.inner_join(incident_metric_snapshots::table.on(true.into_sql::<Bool>())).select((geo_blocks::id, incident_metric_snapshots::id)); } // geo_blocks x incident_metric_snapshots
fn pair_432() { let _ = geo_blocks::table.inner_join(incidents::table.on(true.into_sql::<Bool>())).select((geo_blocks::id, incidents::id)); } // geo_blocks x incidents
fn pair_433() { let _ = geo_blocks::table.inner_join(licenses::table.on(true.into_sql::<Bool>())).select((geo_blocks::id, licenses::id)); } // geo_blocks x licenses
fn pair_434() { let _ = geo_blocks::table.inner_join(mcp_token_grants::table.on(true.into_sql::<Bool>())).select((geo_blocks::id, mcp_token_grants::token_id)); } // geo_blocks x mcp_token_grants
fn pair_435() { let _ = geo_blocks::table.inner_join(mcp_tokens::table.on(true.into_sql::<Bool>())).select((geo_blocks::id, mcp_tokens::id)); } // geo_blocks x mcp_tokens
fn pair_436() { let _ = geo_blocks::table.inner_join(metric_maintenance_state::table.on(true.into_sql::<Bool>())).select((geo_blocks::id, metric_maintenance_state::name)); } // geo_blocks x metric_maintenance_state
fn pair_437() { let _ = geo_blocks::table.inner_join(metric_samples::table.on(true.into_sql::<Bool>())).select((geo_blocks::id, metric_samples::server_id)); } // geo_blocks x metric_samples
fn pair_438() { let _ = geo_blocks::table.inner_join(metric_samples_1m::table.on(true.into_sql::<Bool>())).select((geo_blocks::id, metric_samples_1m::bucket)); } // geo_blocks x metric_samples_1m
fn pair_439() { let _ = geo_blocks::table.inner_join(notification_channels::table.on(true.into_sql::<Bool>())).select((geo_blocks::id, notification_channels::id)); } // geo_blocks x notification_channels
fn pair_440() { let _ = geo_blocks::table.inner_join(notification_dead_letters::table.on(true.into_sql::<Bool>())).select((geo_blocks::id, notification_dead_letters::id)); } // geo_blocks x notification_dead_letters
fn pair_441() { let _ = geo_blocks::table.inner_join(notification_deliveries::table.on(true.into_sql::<Bool>())).select((geo_blocks::id, notification_deliveries::id)); } // geo_blocks x notification_deliveries
fn pair_442() { let _ = geo_blocks::table.inner_join(notification_policy_clusters::table.on(true.into_sql::<Bool>())).select((geo_blocks::id, notification_policy_clusters::cluster_id)); } // geo_blocks x notification_policy_clusters
fn pair_443() { let _ = geo_blocks::table.inner_join(notification_policy_log::table.on(true.into_sql::<Bool>())).select((geo_blocks::id, notification_policy_log::id)); } // geo_blocks x notification_policy_log
fn pair_444() { let _ = geo_blocks::table.inner_join(notification_policy_outbox::table.on(true.into_sql::<Bool>())).select((geo_blocks::id, notification_policy_outbox::id)); } // geo_blocks x notification_policy_outbox
fn pair_445() { let _ = geo_blocks::table.inner_join(notification_policy_rows::table.on(true.into_sql::<Bool>())).select((geo_blocks::id, notification_policy_rows::cluster_id)); } // geo_blocks x notification_policy_rows
fn pair_446() { let _ = geo_blocks::table.inner_join(otps::table.on(true.into_sql::<Bool>())).select((geo_blocks::id, otps::otp_type)); } // geo_blocks x otps
fn pair_447() { let _ = geo_blocks::table.inner_join(process_favorites::table.on(true.into_sql::<Bool>())).select((geo_blocks::id, process_favorites::id)); } // geo_blocks x process_favorites
fn pair_448() { let _ = geo_blocks::table.inner_join(refresh_tokens::table.on(true.into_sql::<Bool>())).select((geo_blocks::id, refresh_tokens::token)); } // geo_blocks x refresh_tokens
fn pair_449() { let _ = geo_blocks::table.inner_join(revoked_agent_certs::table.on(true.into_sql::<Bool>())).select((geo_blocks::id, revoked_agent_certs::serial_hex)); } // geo_blocks x revoked_agent_certs
fn pair_450() { let _ = geo_blocks::table.inner_join(server_license_assignments::table.on(true.into_sql::<Bool>())).select((geo_blocks::id, server_license_assignments::id)); } // geo_blocks x server_license_assignments
fn pair_451() { let _ = geo_blocks::table.inner_join(server_mcp_settings::table.on(true.into_sql::<Bool>())).select((geo_blocks::id, server_mcp_settings::server_id)); } // geo_blocks x server_mcp_settings
fn pair_452() { let _ = geo_blocks::table.inner_join(server_reconnect_otps::table.on(true.into_sql::<Bool>())).select((geo_blocks::id, server_reconnect_otps::server_id)); } // geo_blocks x server_reconnect_otps
fn pair_453() { let _ = geo_blocks::table.inner_join(servers::table.on(true.into_sql::<Bool>())).select((geo_blocks::id, servers::id)); } // geo_blocks x servers
fn pair_454() { let _ = geo_blocks::table.inner_join(telegram_link_tokens::table.on(true.into_sql::<Bool>())).select((geo_blocks::id, telegram_link_tokens::id)); } // geo_blocks x telegram_link_tokens
fn pair_455() { let _ = global_geo_blocks::table.inner_join(incident_events::table.on(true.into_sql::<Bool>())).select((global_geo_blocks::id, incident_events::id)); } // global_geo_blocks x incident_events
fn pair_456() { let _ = global_geo_blocks::table.inner_join(incident_metric_snapshots::table.on(true.into_sql::<Bool>())).select((global_geo_blocks::id, incident_metric_snapshots::id)); } // global_geo_blocks x incident_metric_snapshots
fn pair_457() { let _ = global_geo_blocks::table.inner_join(incidents::table.on(true.into_sql::<Bool>())).select((global_geo_blocks::id, incidents::id)); } // global_geo_blocks x incidents
fn pair_458() { let _ = global_geo_blocks::table.inner_join(licenses::table.on(true.into_sql::<Bool>())).select((global_geo_blocks::id, licenses::id)); } // global_geo_blocks x licenses
fn pair_459() { let _ = global_geo_blocks::table.inner_join(mcp_token_grants::table.on(true.into_sql::<Bool>())).select((global_geo_blocks::id, mcp_token_grants::token_id)); } // global_geo_blocks x mcp_token_grants
fn pair_460() { let _ = global_geo_blocks::table.inner_join(mcp_tokens::table.on(true.into_sql::<Bool>())).select((global_geo_blocks::id, mcp_tokens::id)); } // global_geo_blocks x mcp_tokens
fn pair_461() { let _ = global_geo_blocks::table.inner_join(metric_maintenance_state::table.on(true.into_sql::<Bool>())).select((global_geo_blocks::id, metric_maintenance_state::name)); } // global_geo_blocks x metric_maintenance_state
fn pair_462() { let _ = global_geo_blocks::table.inner_join(metric_samples::table.on(true.into_sql::<Bool>())).select((global_geo_blocks::id, metric_samples::server_id)); } // global_geo_blocks x metric_samples
fn pair_463() { let _ = global_geo_blocks::table.inner_join(metric_samples_1m::table.on(true.into_sql::<Bool>())).select((global_geo_blocks::id, metric_samples_1m::bucket)); } // global_geo_blocks x metric_samples_1m
fn pair_464() { let _ = global_geo_blocks::table.inner_join(notification_channels::table.on(true.into_sql::<Bool>())).select((global_geo_blocks::id, notification_channels::id)); } // global_geo_blocks x notification_channels
fn pair_465() { let _ = global_geo_blocks::table.inner_join(notification_dead_letters::table.on(true.into_sql::<Bool>())).select((global_geo_blocks::id, notification_dead_letters::id)); } // global_geo_blocks x notification_dead_letters
fn pair_466() { let _ = global_geo_blocks::table.inner_join(notification_deliveries::table.on(true.into_sql::<Bool>())).select((global_geo_blocks::id, notification_deliveries::id)); } // global_geo_blocks x notification_deliveries
fn pair_467() { let _ = global_geo_blocks::table.inner_join(notification_policy_clusters::table.on(true.into_sql::<Bool>())).select((global_geo_blocks::id, notification_policy_clusters::cluster_id)); } // global_geo_blocks x notification_policy_clusters
fn pair_468() { let _ = global_geo_blocks::table.inner_join(notification_policy_log::table.on(true.into_sql::<Bool>())).select((global_geo_blocks::id, notification_policy_log::id)); } // global_geo_blocks x notification_policy_log
fn pair_469() { let _ = global_geo_blocks::table.inner_join(notification_policy_outbox::table.on(true.into_sql::<Bool>())).select((global_geo_blocks::id, notification_policy_outbox::id)); } // global_geo_blocks x notification_policy_outbox
fn pair_470() { let _ = global_geo_blocks::table.inner_join(notification_policy_rows::table.on(true.into_sql::<Bool>())).select((global_geo_blocks::id, notification_policy_rows::cluster_id)); } // global_geo_blocks x notification_policy_rows
fn pair_471() { let _ = global_geo_blocks::table.inner_join(otps::table.on(true.into_sql::<Bool>())).select((global_geo_blocks::id, otps::otp_type)); } // global_geo_blocks x otps
fn pair_472() { let _ = global_geo_blocks::table.inner_join(process_favorites::table.on(true.into_sql::<Bool>())).select((global_geo_blocks::id, process_favorites::id)); } // global_geo_blocks x process_favorites
fn pair_473() { let _ = global_geo_blocks::table.inner_join(refresh_tokens::table.on(true.into_sql::<Bool>())).select((global_geo_blocks::id, refresh_tokens::token)); } // global_geo_blocks x refresh_tokens
fn pair_474() { let _ = global_geo_blocks::table.inner_join(revoked_agent_certs::table.on(true.into_sql::<Bool>())).select((global_geo_blocks::id, revoked_agent_certs::serial_hex)); } // global_geo_blocks x revoked_agent_certs
fn pair_475() { let _ = global_geo_blocks::table.inner_join(server_license_assignments::table.on(true.into_sql::<Bool>())).select((global_geo_blocks::id, server_license_assignments::id)); } // global_geo_blocks x server_license_assignments
fn pair_476() { let _ = global_geo_blocks::table.inner_join(server_mcp_settings::table.on(true.into_sql::<Bool>())).select((global_geo_blocks::id, server_mcp_settings::server_id)); } // global_geo_blocks x server_mcp_settings
fn pair_477() { let _ = global_geo_blocks::table.inner_join(server_reconnect_otps::table.on(true.into_sql::<Bool>())).select((global_geo_blocks::id, server_reconnect_otps::server_id)); } // global_geo_blocks x server_reconnect_otps
fn pair_478() { let _ = global_geo_blocks::table.inner_join(servers::table.on(true.into_sql::<Bool>())).select((global_geo_blocks::id, servers::id)); } // global_geo_blocks x servers
fn pair_479() { let _ = global_geo_blocks::table.inner_join(telegram_link_tokens::table.on(true.into_sql::<Bool>())).select((global_geo_blocks::id, telegram_link_tokens::id)); } // global_geo_blocks x telegram_link_tokens
fn pair_480() { let _ = incident_events::table.inner_join(incident_metric_snapshots::table.on(true.into_sql::<Bool>())).select((incident_events::id, incident_metric_snapshots::id)); } // incident_events x incident_metric_snapshots
fn pair_481() { let _ = incident_events::table.inner_join(incidents::table.on(true.into_sql::<Bool>())).select((incident_events::id, incidents::id)); } // incident_events x incidents
fn pair_482() { let _ = incident_events::table.inner_join(licenses::table.on(true.into_sql::<Bool>())).select((incident_events::id, licenses::id)); } // incident_events x licenses
fn pair_483() { let _ = incident_events::table.inner_join(mcp_token_grants::table.on(true.into_sql::<Bool>())).select((incident_events::id, mcp_token_grants::token_id)); } // incident_events x mcp_token_grants
fn pair_484() { let _ = incident_events::table.inner_join(mcp_tokens::table.on(true.into_sql::<Bool>())).select((incident_events::id, mcp_tokens::id)); } // incident_events x mcp_tokens
fn pair_485() { let _ = incident_events::table.inner_join(metric_maintenance_state::table.on(true.into_sql::<Bool>())).select((incident_events::id, metric_maintenance_state::name)); } // incident_events x metric_maintenance_state
fn pair_486() { let _ = incident_events::table.inner_join(metric_samples::table.on(true.into_sql::<Bool>())).select((incident_events::id, metric_samples::server_id)); } // incident_events x metric_samples
fn pair_487() { let _ = incident_events::table.inner_join(metric_samples_1m::table.on(true.into_sql::<Bool>())).select((incident_events::id, metric_samples_1m::bucket)); } // incident_events x metric_samples_1m
fn pair_488() { let _ = incident_events::table.inner_join(notification_channels::table.on(true.into_sql::<Bool>())).select((incident_events::id, notification_channels::id)); } // incident_events x notification_channels
fn pair_489() { let _ = incident_events::table.inner_join(notification_dead_letters::table.on(true.into_sql::<Bool>())).select((incident_events::id, notification_dead_letters::id)); } // incident_events x notification_dead_letters
fn pair_490() { let _ = incident_events::table.inner_join(notification_deliveries::table.on(true.into_sql::<Bool>())).select((incident_events::id, notification_deliveries::id)); } // incident_events x notification_deliveries
fn pair_491() { let _ = incident_events::table.inner_join(notification_policy_clusters::table.on(true.into_sql::<Bool>())).select((incident_events::id, notification_policy_clusters::cluster_id)); } // incident_events x notification_policy_clusters
fn pair_492() { let _ = incident_events::table.inner_join(notification_policy_log::table.on(true.into_sql::<Bool>())).select((incident_events::id, notification_policy_log::id)); } // incident_events x notification_policy_log
fn pair_493() { let _ = incident_events::table.inner_join(notification_policy_outbox::table.on(true.into_sql::<Bool>())).select((incident_events::id, notification_policy_outbox::id)); } // incident_events x notification_policy_outbox
fn pair_494() { let _ = incident_events::table.inner_join(notification_policy_rows::table.on(true.into_sql::<Bool>())).select((incident_events::id, notification_policy_rows::cluster_id)); } // incident_events x notification_policy_rows
fn pair_495() { let _ = incident_events::table.inner_join(otps::table.on(true.into_sql::<Bool>())).select((incident_events::id, otps::otp_type)); } // incident_events x otps
fn pair_496() { let _ = incident_events::table.inner_join(process_favorites::table.on(true.into_sql::<Bool>())).select((incident_events::id, process_favorites::id)); } // incident_events x process_favorites
fn pair_497() { let _ = incident_events::table.inner_join(refresh_tokens::table.on(true.into_sql::<Bool>())).select((incident_events::id, refresh_tokens::token)); } // incident_events x refresh_tokens
fn pair_498() { let _ = incident_events::table.inner_join(revoked_agent_certs::table.on(true.into_sql::<Bool>())).select((incident_events::id, revoked_agent_certs::serial_hex)); } // incident_events x revoked_agent_certs
fn pair_499() { let _ = incident_events::table.inner_join(server_license_assignments::table.on(true.into_sql::<Bool>())).select((incident_events::id, server_license_assignments::id)); } // incident_events x server_license_assignments
fn pair_500() { let _ = incident_events::table.inner_join(server_mcp_settings::table.on(true.into_sql::<Bool>())).select((incident_events::id, server_mcp_settings::server_id)); } // incident_events x server_mcp_settings
fn pair_501() { let _ = incident_events::table.inner_join(server_reconnect_otps::table.on(true.into_sql::<Bool>())).select((incident_events::id, server_reconnect_otps::server_id)); } // incident_events x server_reconnect_otps
fn pair_502() { let _ = incident_events::table.inner_join(servers::table.on(true.into_sql::<Bool>())).select((incident_events::id, servers::id)); } // incident_events x servers
fn pair_503() { let _ = incident_events::table.inner_join(telegram_link_tokens::table.on(true.into_sql::<Bool>())).select((incident_events::id, telegram_link_tokens::id)); } // incident_events x telegram_link_tokens
fn pair_504() { let _ = incident_metric_snapshots::table.inner_join(incidents::table.on(true.into_sql::<Bool>())).select((incident_metric_snapshots::id, incidents::id)); } // incident_metric_snapshots x incidents
fn pair_505() { let _ = incident_metric_snapshots::table.inner_join(licenses::table.on(true.into_sql::<Bool>())).select((incident_metric_snapshots::id, licenses::id)); } // incident_metric_snapshots x licenses
fn pair_506() { let _ = incident_metric_snapshots::table.inner_join(mcp_token_grants::table.on(true.into_sql::<Bool>())).select((incident_metric_snapshots::id, mcp_token_grants::token_id)); } // incident_metric_snapshots x mcp_token_grants
fn pair_507() { let _ = incident_metric_snapshots::table.inner_join(mcp_tokens::table.on(true.into_sql::<Bool>())).select((incident_metric_snapshots::id, mcp_tokens::id)); } // incident_metric_snapshots x mcp_tokens
fn pair_508() { let _ = incident_metric_snapshots::table.inner_join(metric_maintenance_state::table.on(true.into_sql::<Bool>())).select((incident_metric_snapshots::id, metric_maintenance_state::name)); } // incident_metric_snapshots x metric_maintenance_state
fn pair_509() { let _ = incident_metric_snapshots::table.inner_join(metric_samples::table.on(true.into_sql::<Bool>())).select((incident_metric_snapshots::id, metric_samples::server_id)); } // incident_metric_snapshots x metric_samples
fn pair_510() { let _ = incident_metric_snapshots::table.inner_join(metric_samples_1m::table.on(true.into_sql::<Bool>())).select((incident_metric_snapshots::id, metric_samples_1m::bucket)); } // incident_metric_snapshots x metric_samples_1m
fn pair_511() { let _ = incident_metric_snapshots::table.inner_join(notification_channels::table.on(true.into_sql::<Bool>())).select((incident_metric_snapshots::id, notification_channels::id)); } // incident_metric_snapshots x notification_channels
fn pair_512() { let _ = incident_metric_snapshots::table.inner_join(notification_dead_letters::table.on(true.into_sql::<Bool>())).select((incident_metric_snapshots::id, notification_dead_letters::id)); } // incident_metric_snapshots x notification_dead_letters
fn pair_513() { let _ = incident_metric_snapshots::table.inner_join(notification_deliveries::table.on(true.into_sql::<Bool>())).select((incident_metric_snapshots::id, notification_deliveries::id)); } // incident_metric_snapshots x notification_deliveries
fn pair_514() { let _ = incident_metric_snapshots::table.inner_join(notification_policy_clusters::table.on(true.into_sql::<Bool>())).select((incident_metric_snapshots::id, notification_policy_clusters::cluster_id)); } // incident_metric_snapshots x notification_policy_clusters
fn pair_515() { let _ = incident_metric_snapshots::table.inner_join(notification_policy_log::table.on(true.into_sql::<Bool>())).select((incident_metric_snapshots::id, notification_policy_log::id)); } // incident_metric_snapshots x notification_policy_log
fn pair_516() { let _ = incident_metric_snapshots::table.inner_join(notification_policy_outbox::table.on(true.into_sql::<Bool>())).select((incident_metric_snapshots::id, notification_policy_outbox::id)); } // incident_metric_snapshots x notification_policy_outbox
fn pair_517() { let _ = incident_metric_snapshots::table.inner_join(notification_policy_rows::table.on(true.into_sql::<Bool>())).select((incident_metric_snapshots::id, notification_policy_rows::cluster_id)); } // incident_metric_snapshots x notification_policy_rows
fn pair_518() { let _ = incident_metric_snapshots::table.inner_join(otps::table.on(true.into_sql::<Bool>())).select((incident_metric_snapshots::id, otps::otp_type)); } // incident_metric_snapshots x otps
fn pair_519() { let _ = incident_metric_snapshots::table.inner_join(process_favorites::table.on(true.into_sql::<Bool>())).select((incident_metric_snapshots::id, process_favorites::id)); } // incident_metric_snapshots x process_favorites
fn pair_520() { let _ = incident_metric_snapshots::table.inner_join(refresh_tokens::table.on(true.into_sql::<Bool>())).select((incident_metric_snapshots::id, refresh_tokens::token)); } // incident_metric_snapshots x refresh_tokens
fn pair_521() { let _ = incident_metric_snapshots::table.inner_join(revoked_agent_certs::table.on(true.into_sql::<Bool>())).select((incident_metric_snapshots::id, revoked_agent_certs::serial_hex)); } // incident_metric_snapshots x revoked_agent_certs
fn pair_522() { let _ = incident_metric_snapshots::table.inner_join(server_license_assignments::table.on(true.into_sql::<Bool>())).select((incident_metric_snapshots::id, server_license_assignments::id)); } // incident_metric_snapshots x server_license_assignments
fn pair_523() { let _ = incident_metric_snapshots::table.inner_join(server_mcp_settings::table.on(true.into_sql::<Bool>())).select((incident_metric_snapshots::id, server_mcp_settings::server_id)); } // incident_metric_snapshots x server_mcp_settings
fn pair_524() { let _ = incident_metric_snapshots::table.inner_join(server_reconnect_otps::table.on(true.into_sql::<Bool>())).select((incident_metric_snapshots::id, server_reconnect_otps::server_id)); } // incident_metric_snapshots x server_reconnect_otps
fn pair_525() { let _ = incident_metric_snapshots::table.inner_join(servers::table.on(true.into_sql::<Bool>())).select((incident_metric_snapshots::id, servers::id)); } // incident_metric_snapshots x servers
fn pair_526() { let _ = incident_metric_snapshots::table.inner_join(telegram_link_tokens::table.on(true.into_sql::<Bool>())).select((incident_metric_snapshots::id, telegram_link_tokens::id)); } // incident_metric_snapshots x telegram_link_tokens
fn pair_527() { let _ = incidents::table.inner_join(licenses::table.on(true.into_sql::<Bool>())).select((incidents::id, licenses::id)); } // incidents x licenses
fn pair_528() { let _ = incidents::table.inner_join(mcp_token_grants::table.on(true.into_sql::<Bool>())).select((incidents::id, mcp_token_grants::token_id)); } // incidents x mcp_token_grants
fn pair_529() { let _ = incidents::table.inner_join(mcp_tokens::table.on(true.into_sql::<Bool>())).select((incidents::id, mcp_tokens::id)); } // incidents x mcp_tokens
fn pair_530() { let _ = incidents::table.inner_join(metric_maintenance_state::table.on(true.into_sql::<Bool>())).select((incidents::id, metric_maintenance_state::name)); } // incidents x metric_maintenance_state
fn pair_531() { let _ = incidents::table.inner_join(metric_samples::table.on(true.into_sql::<Bool>())).select((incidents::id, metric_samples::server_id)); } // incidents x metric_samples
fn pair_532() { let _ = incidents::table.inner_join(metric_samples_1m::table.on(true.into_sql::<Bool>())).select((incidents::id, metric_samples_1m::bucket)); } // incidents x metric_samples_1m
fn pair_533() { let _ = incidents::table.inner_join(notification_channels::table.on(true.into_sql::<Bool>())).select((incidents::id, notification_channels::id)); } // incidents x notification_channels
fn pair_534() { let _ = incidents::table.inner_join(notification_dead_letters::table.on(true.into_sql::<Bool>())).select((incidents::id, notification_dead_letters::id)); } // incidents x notification_dead_letters
fn pair_535() { let _ = incidents::table.inner_join(notification_deliveries::table.on(true.into_sql::<Bool>())).select((incidents::id, notification_deliveries::id)); } // incidents x notification_deliveries
fn pair_536() { let _ = incidents::table.inner_join(notification_policy_clusters::table.on(true.into_sql::<Bool>())).select((incidents::id, notification_policy_clusters::cluster_id)); } // incidents x notification_policy_clusters
fn pair_537() { let _ = incidents::table.inner_join(notification_policy_log::table.on(true.into_sql::<Bool>())).select((incidents::id, notification_policy_log::id)); } // incidents x notification_policy_log
fn pair_538() { let _ = incidents::table.inner_join(notification_policy_outbox::table.on(true.into_sql::<Bool>())).select((incidents::id, notification_policy_outbox::id)); } // incidents x notification_policy_outbox
fn pair_539() { let _ = incidents::table.inner_join(notification_policy_rows::table.on(true.into_sql::<Bool>())).select((incidents::id, notification_policy_rows::cluster_id)); } // incidents x notification_policy_rows
fn pair_540() { let _ = incidents::table.inner_join(otps::table.on(true.into_sql::<Bool>())).select((incidents::id, otps::otp_type)); } // incidents x otps
fn pair_541() { let _ = incidents::table.inner_join(process_favorites::table.on(true.into_sql::<Bool>())).select((incidents::id, process_favorites::id)); } // incidents x process_favorites
fn pair_542() { let _ = incidents::table.inner_join(refresh_tokens::table.on(true.into_sql::<Bool>())).select((incidents::id, refresh_tokens::token)); } // incidents x refresh_tokens
fn pair_543() { let _ = incidents::table.inner_join(revoked_agent_certs::table.on(true.into_sql::<Bool>())).select((incidents::id, revoked_agent_certs::serial_hex)); } // incidents x revoked_agent_certs
fn pair_544() { let _ = incidents::table.inner_join(server_license_assignments::table.on(true.into_sql::<Bool>())).select((incidents::id, server_license_assignments::id)); } // incidents x server_license_assignments
fn pair_545() { let _ = incidents::table.inner_join(server_mcp_settings::table.on(true.into_sql::<Bool>())).select((incidents::id, server_mcp_settings::server_id)); } // incidents x server_mcp_settings
fn pair_546() { let _ = incidents::table.inner_join(server_reconnect_otps::table.on(true.into_sql::<Bool>())).select((incidents::id, server_reconnect_otps::server_id)); } // incidents x server_reconnect_otps
fn pair_547() { let _ = incidents::table.inner_join(servers::table.on(true.into_sql::<Bool>())).select((incidents::id, servers::id)); } // incidents x servers
fn pair_548() { let _ = incidents::table.inner_join(telegram_link_tokens::table.on(true.into_sql::<Bool>())).select((incidents::id, telegram_link_tokens::id)); } // incidents x telegram_link_tokens
fn pair_549() { let _ = licenses::table.inner_join(mcp_token_grants::table.on(true.into_sql::<Bool>())).select((licenses::id, mcp_token_grants::token_id)); } // licenses x mcp_token_grants
fn pair_550() { let _ = licenses::table.inner_join(mcp_tokens::table.on(true.into_sql::<Bool>())).select((licenses::id, mcp_tokens::id)); } // licenses x mcp_tokens
fn pair_551() { let _ = licenses::table.inner_join(metric_maintenance_state::table.on(true.into_sql::<Bool>())).select((licenses::id, metric_maintenance_state::name)); } // licenses x metric_maintenance_state
fn pair_552() { let _ = licenses::table.inner_join(metric_samples::table.on(true.into_sql::<Bool>())).select((licenses::id, metric_samples::server_id)); } // licenses x metric_samples
fn pair_553() { let _ = licenses::table.inner_join(metric_samples_1m::table.on(true.into_sql::<Bool>())).select((licenses::id, metric_samples_1m::bucket)); } // licenses x metric_samples_1m
fn pair_554() { let _ = licenses::table.inner_join(notification_channels::table.on(true.into_sql::<Bool>())).select((licenses::id, notification_channels::id)); } // licenses x notification_channels
fn pair_555() { let _ = licenses::table.inner_join(notification_dead_letters::table.on(true.into_sql::<Bool>())).select((licenses::id, notification_dead_letters::id)); } // licenses x notification_dead_letters
fn pair_556() { let _ = licenses::table.inner_join(notification_deliveries::table.on(true.into_sql::<Bool>())).select((licenses::id, notification_deliveries::id)); } // licenses x notification_deliveries
fn pair_557() { let _ = licenses::table.inner_join(notification_policy_clusters::table.on(true.into_sql::<Bool>())).select((licenses::id, notification_policy_clusters::cluster_id)); } // licenses x notification_policy_clusters
fn pair_558() { let _ = licenses::table.inner_join(notification_policy_log::table.on(true.into_sql::<Bool>())).select((licenses::id, notification_policy_log::id)); } // licenses x notification_policy_log
fn pair_559() { let _ = licenses::table.inner_join(notification_policy_outbox::table.on(true.into_sql::<Bool>())).select((licenses::id, notification_policy_outbox::id)); } // licenses x notification_policy_outbox
fn pair_560() { let _ = licenses::table.inner_join(notification_policy_rows::table.on(true.into_sql::<Bool>())).select((licenses::id, notification_policy_rows::cluster_id)); } // licenses x notification_policy_rows
fn pair_561() { let _ = licenses::table.inner_join(otps::table.on(true.into_sql::<Bool>())).select((licenses::id, otps::otp_type)); } // licenses x otps
fn pair_562() { let _ = licenses::table.inner_join(process_favorites::table.on(true.into_sql::<Bool>())).select((licenses::id, process_favorites::id)); } // licenses x process_favorites
fn pair_563() { let _ = licenses::table.inner_join(refresh_tokens::table.on(true.into_sql::<Bool>())).select((licenses::id, refresh_tokens::token)); } // licenses x refresh_tokens
fn pair_564() { let _ = licenses::table.inner_join(revoked_agent_certs::table.on(true.into_sql::<Bool>())).select((licenses::id, revoked_agent_certs::serial_hex)); } // licenses x revoked_agent_certs
fn pair_565() { let _ = licenses::table.inner_join(server_license_assignments::table.on(true.into_sql::<Bool>())).select((licenses::id, server_license_assignments::id)); } // licenses x server_license_assignments
fn pair_566() { let _ = licenses::table.inner_join(server_mcp_settings::table.on(true.into_sql::<Bool>())).select((licenses::id, server_mcp_settings::server_id)); } // licenses x server_mcp_settings
fn pair_567() { let _ = licenses::table.inner_join(server_reconnect_otps::table.on(true.into_sql::<Bool>())).select((licenses::id, server_reconnect_otps::server_id)); } // licenses x server_reconnect_otps
fn pair_568() { let _ = licenses::table.inner_join(servers::table.on(true.into_sql::<Bool>())).select((licenses::id, servers::id)); } // licenses x servers
fn pair_569() { let _ = licenses::table.inner_join(telegram_link_tokens::table.on(true.into_sql::<Bool>())).select((licenses::id, telegram_link_tokens::id)); } // licenses x telegram_link_tokens
fn pair_570() { let _ = mcp_token_grants::table.inner_join(mcp_tokens::table.on(true.into_sql::<Bool>())).select((mcp_token_grants::token_id, mcp_tokens::id)); } // mcp_token_grants x mcp_tokens
fn pair_571() { let _ = mcp_token_grants::table.inner_join(metric_maintenance_state::table.on(true.into_sql::<Bool>())).select((mcp_token_grants::token_id, metric_maintenance_state::name)); } // mcp_token_grants x metric_maintenance_state
fn pair_572() { let _ = mcp_token_grants::table.inner_join(metric_samples::table.on(true.into_sql::<Bool>())).select((mcp_token_grants::token_id, metric_samples::server_id)); } // mcp_token_grants x metric_samples
fn pair_573() { let _ = mcp_token_grants::table.inner_join(metric_samples_1m::table.on(true.into_sql::<Bool>())).select((mcp_token_grants::token_id, metric_samples_1m::bucket)); } // mcp_token_grants x metric_samples_1m
fn pair_574() { let _ = mcp_token_grants::table.inner_join(notification_channels::table.on(true.into_sql::<Bool>())).select((mcp_token_grants::token_id, notification_channels::id)); } // mcp_token_grants x notification_channels
fn pair_575() { let _ = mcp_token_grants::table.inner_join(notification_dead_letters::table.on(true.into_sql::<Bool>())).select((mcp_token_grants::token_id, notification_dead_letters::id)); } // mcp_token_grants x notification_dead_letters
fn pair_576() { let _ = mcp_token_grants::table.inner_join(notification_deliveries::table.on(true.into_sql::<Bool>())).select((mcp_token_grants::token_id, notification_deliveries::id)); } // mcp_token_grants x notification_deliveries
fn pair_577() { let _ = mcp_token_grants::table.inner_join(notification_policy_clusters::table.on(true.into_sql::<Bool>())).select((mcp_token_grants::token_id, notification_policy_clusters::cluster_id)); } // mcp_token_grants x notification_policy_clusters
fn pair_578() { let _ = mcp_token_grants::table.inner_join(notification_policy_log::table.on(true.into_sql::<Bool>())).select((mcp_token_grants::token_id, notification_policy_log::id)); } // mcp_token_grants x notification_policy_log
fn pair_579() { let _ = mcp_token_grants::table.inner_join(notification_policy_outbox::table.on(true.into_sql::<Bool>())).select((mcp_token_grants::token_id, notification_policy_outbox::id)); } // mcp_token_grants x notification_policy_outbox
fn pair_580() { let _ = mcp_token_grants::table.inner_join(notification_policy_rows::table.on(true.into_sql::<Bool>())).select((mcp_token_grants::token_id, notification_policy_rows::cluster_id)); } // mcp_token_grants x notification_policy_rows
fn pair_581() { let _ = mcp_token_grants::table.inner_join(otps::table.on(true.into_sql::<Bool>())).select((mcp_token_grants::token_id, otps::otp_type)); } // mcp_token_grants x otps
fn pair_582() { let _ = mcp_token_grants::table.inner_join(process_favorites::table.on(true.into_sql::<Bool>())).select((mcp_token_grants::token_id, process_favorites::id)); } // mcp_token_grants x process_favorites
fn pair_583() { let _ = mcp_token_grants::table.inner_join(refresh_tokens::table.on(true.into_sql::<Bool>())).select((mcp_token_grants::token_id, refresh_tokens::token)); } // mcp_token_grants x refresh_tokens
fn pair_584() { let _ = mcp_token_grants::table.inner_join(revoked_agent_certs::table.on(true.into_sql::<Bool>())).select((mcp_token_grants::token_id, revoked_agent_certs::serial_hex)); } // mcp_token_grants x revoked_agent_certs
fn pair_585() { let _ = mcp_token_grants::table.inner_join(server_license_assignments::table.on(true.into_sql::<Bool>())).select((mcp_token_grants::token_id, server_license_assignments::id)); } // mcp_token_grants x server_license_assignments
fn pair_586() { let _ = mcp_token_grants::table.inner_join(server_mcp_settings::table.on(true.into_sql::<Bool>())).select((mcp_token_grants::token_id, server_mcp_settings::server_id)); } // mcp_token_grants x server_mcp_settings
fn pair_587() { let _ = mcp_token_grants::table.inner_join(server_reconnect_otps::table.on(true.into_sql::<Bool>())).select((mcp_token_grants::token_id, server_reconnect_otps::server_id)); } // mcp_token_grants x server_reconnect_otps
fn pair_588() { let _ = mcp_token_grants::table.inner_join(servers::table.on(true.into_sql::<Bool>())).select((mcp_token_grants::token_id, servers::id)); } // mcp_token_grants x servers
fn pair_589() { let _ = mcp_token_grants::table.inner_join(telegram_link_tokens::table.on(true.into_sql::<Bool>())).select((mcp_token_grants::token_id, telegram_link_tokens::id)); } // mcp_token_grants x telegram_link_tokens
fn pair_590() { let _ = mcp_tokens::table.inner_join(metric_maintenance_state::table.on(true.into_sql::<Bool>())).select((mcp_tokens::id, metric_maintenance_state::name)); } // mcp_tokens x metric_maintenance_state
fn pair_591() { let _ = mcp_tokens::table.inner_join(metric_samples::table.on(true.into_sql::<Bool>())).select((mcp_tokens::id, metric_samples::server_id)); } // mcp_tokens x metric_samples
fn pair_592() { let _ = mcp_tokens::table.inner_join(metric_samples_1m::table.on(true.into_sql::<Bool>())).select((mcp_tokens::id, metric_samples_1m::bucket)); } // mcp_tokens x metric_samples_1m
fn pair_593() { let _ = mcp_tokens::table.inner_join(notification_channels::table.on(true.into_sql::<Bool>())).select((mcp_tokens::id, notification_channels::id)); } // mcp_tokens x notification_channels
fn pair_594() { let _ = mcp_tokens::table.inner_join(notification_dead_letters::table.on(true.into_sql::<Bool>())).select((mcp_tokens::id, notification_dead_letters::id)); } // mcp_tokens x notification_dead_letters
fn pair_595() { let _ = mcp_tokens::table.inner_join(notification_deliveries::table.on(true.into_sql::<Bool>())).select((mcp_tokens::id, notification_deliveries::id)); } // mcp_tokens x notification_deliveries
fn pair_596() { let _ = mcp_tokens::table.inner_join(notification_policy_clusters::table.on(true.into_sql::<Bool>())).select((mcp_tokens::id, notification_policy_clusters::cluster_id)); } // mcp_tokens x notification_policy_clusters
fn pair_597() { let _ = mcp_tokens::table.inner_join(notification_policy_log::table.on(true.into_sql::<Bool>())).select((mcp_tokens::id, notification_policy_log::id)); } // mcp_tokens x notification_policy_log
fn pair_598() { let _ = mcp_tokens::table.inner_join(notification_policy_outbox::table.on(true.into_sql::<Bool>())).select((mcp_tokens::id, notification_policy_outbox::id)); } // mcp_tokens x notification_policy_outbox
fn pair_599() { let _ = mcp_tokens::table.inner_join(notification_policy_rows::table.on(true.into_sql::<Bool>())).select((mcp_tokens::id, notification_policy_rows::cluster_id)); } // mcp_tokens x notification_policy_rows
fn pair_600() { let _ = mcp_tokens::table.inner_join(otps::table.on(true.into_sql::<Bool>())).select((mcp_tokens::id, otps::otp_type)); } // mcp_tokens x otps
fn pair_601() { let _ = mcp_tokens::table.inner_join(process_favorites::table.on(true.into_sql::<Bool>())).select((mcp_tokens::id, process_favorites::id)); } // mcp_tokens x process_favorites
fn pair_602() { let _ = mcp_tokens::table.inner_join(refresh_tokens::table.on(true.into_sql::<Bool>())).select((mcp_tokens::id, refresh_tokens::token)); } // mcp_tokens x refresh_tokens
fn pair_603() { let _ = mcp_tokens::table.inner_join(revoked_agent_certs::table.on(true.into_sql::<Bool>())).select((mcp_tokens::id, revoked_agent_certs::serial_hex)); } // mcp_tokens x revoked_agent_certs
fn pair_604() { let _ = mcp_tokens::table.inner_join(server_license_assignments::table.on(true.into_sql::<Bool>())).select((mcp_tokens::id, server_license_assignments::id)); } // mcp_tokens x server_license_assignments
fn pair_605() { let _ = mcp_tokens::table.inner_join(server_mcp_settings::table.on(true.into_sql::<Bool>())).select((mcp_tokens::id, server_mcp_settings::server_id)); } // mcp_tokens x server_mcp_settings
fn pair_606() { let _ = mcp_tokens::table.inner_join(server_reconnect_otps::table.on(true.into_sql::<Bool>())).select((mcp_tokens::id, server_reconnect_otps::server_id)); } // mcp_tokens x server_reconnect_otps
fn pair_607() { let _ = mcp_tokens::table.inner_join(servers::table.on(true.into_sql::<Bool>())).select((mcp_tokens::id, servers::id)); } // mcp_tokens x servers
fn pair_608() { let _ = mcp_tokens::table.inner_join(telegram_link_tokens::table.on(true.into_sql::<Bool>())).select((mcp_tokens::id, telegram_link_tokens::id)); } // mcp_tokens x telegram_link_tokens
fn pair_609() { let _ = metric_maintenance_state::table.inner_join(metric_samples::table.on(true.into_sql::<Bool>())).select((metric_maintenance_state::name, metric_samples::server_id)); } // metric_maintenance_state x metric_samples
fn pair_610() { let _ = metric_maintenance_state::table.inner_join(metric_samples_1m::table.on(true.into_sql::<Bool>())).select((metric_maintenance_state::name, metric_samples_1m::bucket)); } // metric_maintenance_state x metric_samples_1m
fn pair_611() { let _ = metric_maintenance_state::table.inner_join(notification_channels::table.on(true.into_sql::<Bool>())).select((metric_maintenance_state::name, notification_channels::id)); } // metric_maintenance_state x notification_channels
fn pair_612() { let _ = metric_maintenance_state::table.inner_join(notification_dead_letters::table.on(true.into_sql::<Bool>())).select((metric_maintenance_state::name, notification_dead_letters::id)); } // metric_maintenance_state x notification_dead_letters
fn pair_613() { let _ = metric_maintenance_state::table.inner_join(notification_deliveries::table.on(true.into_sql::<Bool>())).select((metric_maintenance_state::name, notification_deliveries::id)); } // metric_maintenance_state x notification_deliveries
fn pair_614() { let _ = metric_maintenance_state::table.inner_join(notification_policy_clusters::table.on(true.into_sql::<Bool>())).select((metric_maintenance_state::name, notification_policy_clusters::cluster_id)); } // metric_maintenance_state x notification_policy_clusters
fn pair_615() { let _ = metric_maintenance_state::table.inner_join(notification_policy_log::table.on(true.into_sql::<Bool>())).select((metric_maintenance_state::name, notification_policy_log::id)); } // metric_maintenance_state x notification_policy_log
fn pair_616() { let _ = metric_maintenance_state::table.inner_join(notification_policy_outbox::table.on(true.into_sql::<Bool>())).select((metric_maintenance_state::name, notification_policy_outbox::id)); } // metric_maintenance_state x notification_policy_outbox
fn pair_617() { let _ = metric_maintenance_state::table.inner_join(notification_policy_rows::table.on(true.into_sql::<Bool>())).select((metric_maintenance_state::name, notification_policy_rows::cluster_id)); } // metric_maintenance_state x notification_policy_rows
fn pair_618() { let _ = metric_maintenance_state::table.inner_join(otps::table.on(true.into_sql::<Bool>())).select((metric_maintenance_state::name, otps::otp_type)); } // metric_maintenance_state x otps
fn pair_619() { let _ = metric_maintenance_state::table.inner_join(process_favorites::table.on(true.into_sql::<Bool>())).select((metric_maintenance_state::name, process_favorites::id)); } // metric_maintenance_state x process_favorites
fn pair_620() { let _ = metric_maintenance_state::table.inner_join(refresh_tokens::table.on(true.into_sql::<Bool>())).select((metric_maintenance_state::name, refresh_tokens::token)); } // metric_maintenance_state x refresh_tokens
fn pair_621() { let _ = metric_maintenance_state::table.inner_join(revoked_agent_certs::table.on(true.into_sql::<Bool>())).select((metric_maintenance_state::name, revoked_agent_certs::serial_hex)); } // metric_maintenance_state x revoked_agent_certs
fn pair_622() { let _ = metric_maintenance_state::table.inner_join(server_license_assignments::table.on(true.into_sql::<Bool>())).select((metric_maintenance_state::name, server_license_assignments::id)); } // metric_maintenance_state x server_license_assignments
fn pair_623() { let _ = metric_maintenance_state::table.inner_join(server_mcp_settings::table.on(true.into_sql::<Bool>())).select((metric_maintenance_state::name, server_mcp_settings::server_id)); } // metric_maintenance_state x server_mcp_settings
fn pair_624() { let _ = metric_maintenance_state::table.inner_join(server_reconnect_otps::table.on(true.into_sql::<Bool>())).select((metric_maintenance_state::name, server_reconnect_otps::server_id)); } // metric_maintenance_state x server_reconnect_otps
fn pair_625() { let _ = metric_maintenance_state::table.inner_join(servers::table.on(true.into_sql::<Bool>())).select((metric_maintenance_state::name, servers::id)); } // metric_maintenance_state x servers
fn pair_626() { let _ = metric_maintenance_state::table.inner_join(telegram_link_tokens::table.on(true.into_sql::<Bool>())).select((metric_maintenance_state::name, telegram_link_tokens::id)); } // metric_maintenance_state x telegram_link_tokens
fn pair_627() { let _ = metric_samples::table.inner_join(metric_samples_1m::table.on(true.into_sql::<Bool>())).select((metric_samples::server_id, metric_samples_1m::bucket)); } // metric_samples x metric_samples_1m
fn pair_628() { let _ = metric_samples::table.inner_join(notification_channels::table.on(true.into_sql::<Bool>())).select((metric_samples::server_id, notification_channels::id)); } // metric_samples x notification_channels
fn pair_629() { let _ = metric_samples::table.inner_join(notification_dead_letters::table.on(true.into_sql::<Bool>())).select((metric_samples::server_id, notification_dead_letters::id)); } // metric_samples x notification_dead_letters
fn pair_630() { let _ = metric_samples::table.inner_join(notification_deliveries::table.on(true.into_sql::<Bool>())).select((metric_samples::server_id, notification_deliveries::id)); } // metric_samples x notification_deliveries
fn pair_631() { let _ = metric_samples::table.inner_join(notification_policy_clusters::table.on(true.into_sql::<Bool>())).select((metric_samples::server_id, notification_policy_clusters::cluster_id)); } // metric_samples x notification_policy_clusters
fn pair_632() { let _ = metric_samples::table.inner_join(notification_policy_log::table.on(true.into_sql::<Bool>())).select((metric_samples::server_id, notification_policy_log::id)); } // metric_samples x notification_policy_log
fn pair_633() { let _ = metric_samples::table.inner_join(notification_policy_outbox::table.on(true.into_sql::<Bool>())).select((metric_samples::server_id, notification_policy_outbox::id)); } // metric_samples x notification_policy_outbox
fn pair_634() { let _ = metric_samples::table.inner_join(notification_policy_rows::table.on(true.into_sql::<Bool>())).select((metric_samples::server_id, notification_policy_rows::cluster_id)); } // metric_samples x notification_policy_rows
fn pair_635() { let _ = metric_samples::table.inner_join(otps::table.on(true.into_sql::<Bool>())).select((metric_samples::server_id, otps::otp_type)); } // metric_samples x otps
fn pair_636() { let _ = metric_samples::table.inner_join(process_favorites::table.on(true.into_sql::<Bool>())).select((metric_samples::server_id, process_favorites::id)); } // metric_samples x process_favorites
fn pair_637() { let _ = metric_samples::table.inner_join(refresh_tokens::table.on(true.into_sql::<Bool>())).select((metric_samples::server_id, refresh_tokens::token)); } // metric_samples x refresh_tokens
fn pair_638() { let _ = metric_samples::table.inner_join(revoked_agent_certs::table.on(true.into_sql::<Bool>())).select((metric_samples::server_id, revoked_agent_certs::serial_hex)); } // metric_samples x revoked_agent_certs
fn pair_639() { let _ = metric_samples::table.inner_join(server_license_assignments::table.on(true.into_sql::<Bool>())).select((metric_samples::server_id, server_license_assignments::id)); } // metric_samples x server_license_assignments
fn pair_640() { let _ = metric_samples::table.inner_join(server_mcp_settings::table.on(true.into_sql::<Bool>())).select((metric_samples::server_id, server_mcp_settings::server_id)); } // metric_samples x server_mcp_settings
fn pair_641() { let _ = metric_samples::table.inner_join(server_reconnect_otps::table.on(true.into_sql::<Bool>())).select((metric_samples::server_id, server_reconnect_otps::server_id)); } // metric_samples x server_reconnect_otps
fn pair_642() { let _ = metric_samples::table.inner_join(servers::table.on(true.into_sql::<Bool>())).select((metric_samples::server_id, servers::id)); } // metric_samples x servers
fn pair_643() { let _ = metric_samples::table.inner_join(telegram_link_tokens::table.on(true.into_sql::<Bool>())).select((metric_samples::server_id, telegram_link_tokens::id)); } // metric_samples x telegram_link_tokens
fn pair_644() { let _ = metric_samples_1m::table.inner_join(notification_channels::table.on(true.into_sql::<Bool>())).select((metric_samples_1m::bucket, notification_channels::id)); } // metric_samples_1m x notification_channels
fn pair_645() { let _ = metric_samples_1m::table.inner_join(notification_dead_letters::table.on(true.into_sql::<Bool>())).select((metric_samples_1m::bucket, notification_dead_letters::id)); } // metric_samples_1m x notification_dead_letters
fn pair_646() { let _ = metric_samples_1m::table.inner_join(notification_deliveries::table.on(true.into_sql::<Bool>())).select((metric_samples_1m::bucket, notification_deliveries::id)); } // metric_samples_1m x notification_deliveries
fn pair_647() { let _ = metric_samples_1m::table.inner_join(notification_policy_clusters::table.on(true.into_sql::<Bool>())).select((metric_samples_1m::bucket, notification_policy_clusters::cluster_id)); } // metric_samples_1m x notification_policy_clusters
fn pair_648() { let _ = metric_samples_1m::table.inner_join(notification_policy_log::table.on(true.into_sql::<Bool>())).select((metric_samples_1m::bucket, notification_policy_log::id)); } // metric_samples_1m x notification_policy_log
fn pair_649() { let _ = metric_samples_1m::table.inner_join(notification_policy_outbox::table.on(true.into_sql::<Bool>())).select((metric_samples_1m::bucket, notification_policy_outbox::id)); } // metric_samples_1m x notification_policy_outbox
fn pair_650() { let _ = metric_samples_1m::table.inner_join(notification_policy_rows::table.on(true.into_sql::<Bool>())).select((metric_samples_1m::bucket, notification_policy_rows::cluster_id)); } // metric_samples_1m x notification_policy_rows
fn pair_651() { let _ = metric_samples_1m::table.inner_join(otps::table.on(true.into_sql::<Bool>())).select((metric_samples_1m::bucket, otps::otp_type)); } // metric_samples_1m x otps
fn pair_652() { let _ = metric_samples_1m::table.inner_join(process_favorites::table.on(true.into_sql::<Bool>())).select((metric_samples_1m::bucket, process_favorites::id)); } // metric_samples_1m x process_favorites
fn pair_653() { let _ = metric_samples_1m::table.inner_join(refresh_tokens::table.on(true.into_sql::<Bool>())).select((metric_samples_1m::bucket, refresh_tokens::token)); } // metric_samples_1m x refresh_tokens
fn pair_654() { let _ = metric_samples_1m::table.inner_join(revoked_agent_certs::table.on(true.into_sql::<Bool>())).select((metric_samples_1m::bucket, revoked_agent_certs::serial_hex)); } // metric_samples_1m x revoked_agent_certs
fn pair_655() { let _ = metric_samples_1m::table.inner_join(server_license_assignments::table.on(true.into_sql::<Bool>())).select((metric_samples_1m::bucket, server_license_assignments::id)); } // metric_samples_1m x server_license_assignments
fn pair_656() { let _ = metric_samples_1m::table.inner_join(server_mcp_settings::table.on(true.into_sql::<Bool>())).select((metric_samples_1m::bucket, server_mcp_settings::server_id)); } // metric_samples_1m x server_mcp_settings
fn pair_657() { let _ = metric_samples_1m::table.inner_join(server_reconnect_otps::table.on(true.into_sql::<Bool>())).select((metric_samples_1m::bucket, server_reconnect_otps::server_id)); } // metric_samples_1m x server_reconnect_otps
fn pair_658() { let _ = metric_samples_1m::table.inner_join(servers::table.on(true.into_sql::<Bool>())).select((metric_samples_1m::bucket, servers::id)); } // metric_samples_1m x servers
fn pair_659() { let _ = metric_samples_1m::table.inner_join(telegram_link_tokens::table.on(true.into_sql::<Bool>())).select((metric_samples_1m::bucket, telegram_link_tokens::id)); } // metric_samples_1m x telegram_link_tokens
fn pair_660() { let _ = notification_channels::table.inner_join(notification_dead_letters::table.on(true.into_sql::<Bool>())).select((notification_channels::id, notification_dead_letters::id)); } // notification_channels x notification_dead_letters
fn pair_661() { let _ = notification_channels::table.inner_join(notification_deliveries::table.on(true.into_sql::<Bool>())).select((notification_channels::id, notification_deliveries::id)); } // notification_channels x notification_deliveries
fn pair_662() { let _ = notification_channels::table.inner_join(notification_policy_clusters::table.on(true.into_sql::<Bool>())).select((notification_channels::id, notification_policy_clusters::cluster_id)); } // notification_channels x notification_policy_clusters
fn pair_663() { let _ = notification_channels::table.inner_join(notification_policy_log::table.on(true.into_sql::<Bool>())).select((notification_channels::id, notification_policy_log::id)); } // notification_channels x notification_policy_log
fn pair_664() { let _ = notification_channels::table.inner_join(notification_policy_outbox::table.on(true.into_sql::<Bool>())).select((notification_channels::id, notification_policy_outbox::id)); } // notification_channels x notification_policy_outbox
fn pair_665() { let _ = notification_channels::table.inner_join(notification_policy_rows::table.on(true.into_sql::<Bool>())).select((notification_channels::id, notification_policy_rows::cluster_id)); } // notification_channels x notification_policy_rows
fn pair_666() { let _ = notification_channels::table.inner_join(otps::table.on(true.into_sql::<Bool>())).select((notification_channels::id, otps::otp_type)); } // notification_channels x otps
fn pair_667() { let _ = notification_channels::table.inner_join(process_favorites::table.on(true.into_sql::<Bool>())).select((notification_channels::id, process_favorites::id)); } // notification_channels x process_favorites
fn pair_668() { let _ = notification_channels::table.inner_join(refresh_tokens::table.on(true.into_sql::<Bool>())).select((notification_channels::id, refresh_tokens::token)); } // notification_channels x refresh_tokens
fn pair_669() { let _ = notification_channels::table.inner_join(revoked_agent_certs::table.on(true.into_sql::<Bool>())).select((notification_channels::id, revoked_agent_certs::serial_hex)); } // notification_channels x revoked_agent_certs
fn pair_670() { let _ = notification_channels::table.inner_join(server_license_assignments::table.on(true.into_sql::<Bool>())).select((notification_channels::id, server_license_assignments::id)); } // notification_channels x server_license_assignments
fn pair_671() { let _ = notification_channels::table.inner_join(server_mcp_settings::table.on(true.into_sql::<Bool>())).select((notification_channels::id, server_mcp_settings::server_id)); } // notification_channels x server_mcp_settings
fn pair_672() { let _ = notification_channels::table.inner_join(server_reconnect_otps::table.on(true.into_sql::<Bool>())).select((notification_channels::id, server_reconnect_otps::server_id)); } // notification_channels x server_reconnect_otps
fn pair_673() { let _ = notification_channels::table.inner_join(servers::table.on(true.into_sql::<Bool>())).select((notification_channels::id, servers::id)); } // notification_channels x servers
fn pair_674() { let _ = notification_channels::table.inner_join(telegram_link_tokens::table.on(true.into_sql::<Bool>())).select((notification_channels::id, telegram_link_tokens::id)); } // notification_channels x telegram_link_tokens
fn pair_675() { let _ = notification_dead_letters::table.inner_join(notification_deliveries::table.on(true.into_sql::<Bool>())).select((notification_dead_letters::id, notification_deliveries::id)); } // notification_dead_letters x notification_deliveries
fn pair_676() { let _ = notification_dead_letters::table.inner_join(notification_policy_clusters::table.on(true.into_sql::<Bool>())).select((notification_dead_letters::id, notification_policy_clusters::cluster_id)); } // notification_dead_letters x notification_policy_clusters
fn pair_677() { let _ = notification_dead_letters::table.inner_join(notification_policy_log::table.on(true.into_sql::<Bool>())).select((notification_dead_letters::id, notification_policy_log::id)); } // notification_dead_letters x notification_policy_log
fn pair_678() { let _ = notification_dead_letters::table.inner_join(notification_policy_outbox::table.on(true.into_sql::<Bool>())).select((notification_dead_letters::id, notification_policy_outbox::id)); } // notification_dead_letters x notification_policy_outbox
fn pair_679() { let _ = notification_dead_letters::table.inner_join(notification_policy_rows::table.on(true.into_sql::<Bool>())).select((notification_dead_letters::id, notification_policy_rows::cluster_id)); } // notification_dead_letters x notification_policy_rows
fn pair_680() { let _ = notification_dead_letters::table.inner_join(otps::table.on(true.into_sql::<Bool>())).select((notification_dead_letters::id, otps::otp_type)); } // notification_dead_letters x otps
fn pair_681() { let _ = notification_dead_letters::table.inner_join(process_favorites::table.on(true.into_sql::<Bool>())).select((notification_dead_letters::id, process_favorites::id)); } // notification_dead_letters x process_favorites
fn pair_682() { let _ = notification_dead_letters::table.inner_join(refresh_tokens::table.on(true.into_sql::<Bool>())).select((notification_dead_letters::id, refresh_tokens::token)); } // notification_dead_letters x refresh_tokens
fn pair_683() { let _ = notification_dead_letters::table.inner_join(revoked_agent_certs::table.on(true.into_sql::<Bool>())).select((notification_dead_letters::id, revoked_agent_certs::serial_hex)); } // notification_dead_letters x revoked_agent_certs
fn pair_684() { let _ = notification_dead_letters::table.inner_join(server_license_assignments::table.on(true.into_sql::<Bool>())).select((notification_dead_letters::id, server_license_assignments::id)); } // notification_dead_letters x server_license_assignments
fn pair_685() { let _ = notification_dead_letters::table.inner_join(server_mcp_settings::table.on(true.into_sql::<Bool>())).select((notification_dead_letters::id, server_mcp_settings::server_id)); } // notification_dead_letters x server_mcp_settings
fn pair_686() { let _ = notification_dead_letters::table.inner_join(server_reconnect_otps::table.on(true.into_sql::<Bool>())).select((notification_dead_letters::id, server_reconnect_otps::server_id)); } // notification_dead_letters x server_reconnect_otps
fn pair_687() { let _ = notification_dead_letters::table.inner_join(servers::table.on(true.into_sql::<Bool>())).select((notification_dead_letters::id, servers::id)); } // notification_dead_letters x servers
fn pair_688() { let _ = notification_dead_letters::table.inner_join(telegram_link_tokens::table.on(true.into_sql::<Bool>())).select((notification_dead_letters::id, telegram_link_tokens::id)); } // notification_dead_letters x telegram_link_tokens
fn pair_689() { let _ = notification_deliveries::table.inner_join(notification_policy_clusters::table.on(true.into_sql::<Bool>())).select((notification_deliveries::id, notification_policy_clusters::cluster_id)); } // notification_deliveries x notification_policy_clusters
fn pair_690() { let _ = notification_deliveries::table.inner_join(notification_policy_log::table.on(true.into_sql::<Bool>())).select((notification_deliveries::id, notification_policy_log::id)); } // notification_deliveries x notification_policy_log
fn pair_691() { let _ = notification_deliveries::table.inner_join(notification_policy_outbox::table.on(true.into_sql::<Bool>())).select((notification_deliveries::id, notification_policy_outbox::id)); } // notification_deliveries x notification_policy_outbox
fn pair_692() { let _ = notification_deliveries::table.inner_join(notification_policy_rows::table.on(true.into_sql::<Bool>())).select((notification_deliveries::id, notification_policy_rows::cluster_id)); } // notification_deliveries x notification_policy_rows
fn pair_693() { let _ = notification_deliveries::table.inner_join(otps::table.on(true.into_sql::<Bool>())).select((notification_deliveries::id, otps::otp_type)); } // notification_deliveries x otps
fn pair_694() { let _ = notification_deliveries::table.inner_join(process_favorites::table.on(true.into_sql::<Bool>())).select((notification_deliveries::id, process_favorites::id)); } // notification_deliveries x process_favorites
fn pair_695() { let _ = notification_deliveries::table.inner_join(refresh_tokens::table.on(true.into_sql::<Bool>())).select((notification_deliveries::id, refresh_tokens::token)); } // notification_deliveries x refresh_tokens
fn pair_696() { let _ = notification_deliveries::table.inner_join(revoked_agent_certs::table.on(true.into_sql::<Bool>())).select((notification_deliveries::id, revoked_agent_certs::serial_hex)); } // notification_deliveries x revoked_agent_certs
fn pair_697() { let _ = notification_deliveries::table.inner_join(server_license_assignments::table.on(true.into_sql::<Bool>())).select((notification_deliveries::id, server_license_assignments::id)); } // notification_deliveries x server_license_assignments
fn pair_698() { let _ = notification_deliveries::table.inner_join(server_mcp_settings::table.on(true.into_sql::<Bool>())).select((notification_deliveries::id, server_mcp_settings::server_id)); } // notification_deliveries x server_mcp_settings
fn pair_699() { let _ = notification_deliveries::table.inner_join(server_reconnect_otps::table.on(true.into_sql::<Bool>())).select((notification_deliveries::id, server_reconnect_otps::server_id)); } // notification_deliveries x server_reconnect_otps
fn pair_700() { let _ = notification_deliveries::table.inner_join(servers::table.on(true.into_sql::<Bool>())).select((notification_deliveries::id, servers::id)); } // notification_deliveries x servers
fn pair_701() { let _ = notification_deliveries::table.inner_join(telegram_link_tokens::table.on(true.into_sql::<Bool>())).select((notification_deliveries::id, telegram_link_tokens::id)); } // notification_deliveries x telegram_link_tokens
fn pair_702() { let _ = notification_policy_clusters::table.inner_join(notification_policy_log::table.on(true.into_sql::<Bool>())).select((notification_policy_clusters::cluster_id, notification_policy_log::id)); } // notification_policy_clusters x notification_policy_log
fn pair_703() { let _ = notification_policy_clusters::table.inner_join(notification_policy_outbox::table.on(true.into_sql::<Bool>())).select((notification_policy_clusters::cluster_id, notification_policy_outbox::id)); } // notification_policy_clusters x notification_policy_outbox
fn pair_704() { let _ = notification_policy_clusters::table.inner_join(notification_policy_rows::table.on(true.into_sql::<Bool>())).select((notification_policy_clusters::cluster_id, notification_policy_rows::cluster_id)); } // notification_policy_clusters x notification_policy_rows
fn pair_705() { let _ = notification_policy_clusters::table.inner_join(otps::table.on(true.into_sql::<Bool>())).select((notification_policy_clusters::cluster_id, otps::otp_type)); } // notification_policy_clusters x otps
fn pair_706() { let _ = notification_policy_clusters::table.inner_join(process_favorites::table.on(true.into_sql::<Bool>())).select((notification_policy_clusters::cluster_id, process_favorites::id)); } // notification_policy_clusters x process_favorites
fn pair_707() { let _ = notification_policy_clusters::table.inner_join(refresh_tokens::table.on(true.into_sql::<Bool>())).select((notification_policy_clusters::cluster_id, refresh_tokens::token)); } // notification_policy_clusters x refresh_tokens
fn pair_708() { let _ = notification_policy_clusters::table.inner_join(revoked_agent_certs::table.on(true.into_sql::<Bool>())).select((notification_policy_clusters::cluster_id, revoked_agent_certs::serial_hex)); } // notification_policy_clusters x revoked_agent_certs
fn pair_709() { let _ = notification_policy_clusters::table.inner_join(server_license_assignments::table.on(true.into_sql::<Bool>())).select((notification_policy_clusters::cluster_id, server_license_assignments::id)); } // notification_policy_clusters x server_license_assignments
fn pair_710() { let _ = notification_policy_clusters::table.inner_join(server_mcp_settings::table.on(true.into_sql::<Bool>())).select((notification_policy_clusters::cluster_id, server_mcp_settings::server_id)); } // notification_policy_clusters x server_mcp_settings
fn pair_711() { let _ = notification_policy_clusters::table.inner_join(server_reconnect_otps::table.on(true.into_sql::<Bool>())).select((notification_policy_clusters::cluster_id, server_reconnect_otps::server_id)); } // notification_policy_clusters x server_reconnect_otps
fn pair_712() { let _ = notification_policy_clusters::table.inner_join(servers::table.on(true.into_sql::<Bool>())).select((notification_policy_clusters::cluster_id, servers::id)); } // notification_policy_clusters x servers
fn pair_713() { let _ = notification_policy_clusters::table.inner_join(telegram_link_tokens::table.on(true.into_sql::<Bool>())).select((notification_policy_clusters::cluster_id, telegram_link_tokens::id)); } // notification_policy_clusters x telegram_link_tokens
fn pair_714() { let _ = notification_policy_log::table.inner_join(notification_policy_outbox::table.on(true.into_sql::<Bool>())).select((notification_policy_log::id, notification_policy_outbox::id)); } // notification_policy_log x notification_policy_outbox
fn pair_715() { let _ = notification_policy_log::table.inner_join(notification_policy_rows::table.on(true.into_sql::<Bool>())).select((notification_policy_log::id, notification_policy_rows::cluster_id)); } // notification_policy_log x notification_policy_rows
fn pair_716() { let _ = notification_policy_log::table.inner_join(otps::table.on(true.into_sql::<Bool>())).select((notification_policy_log::id, otps::otp_type)); } // notification_policy_log x otps
fn pair_717() { let _ = notification_policy_log::table.inner_join(process_favorites::table.on(true.into_sql::<Bool>())).select((notification_policy_log::id, process_favorites::id)); } // notification_policy_log x process_favorites
fn pair_718() { let _ = notification_policy_log::table.inner_join(refresh_tokens::table.on(true.into_sql::<Bool>())).select((notification_policy_log::id, refresh_tokens::token)); } // notification_policy_log x refresh_tokens
fn pair_719() { let _ = notification_policy_log::table.inner_join(revoked_agent_certs::table.on(true.into_sql::<Bool>())).select((notification_policy_log::id, revoked_agent_certs::serial_hex)); } // notification_policy_log x revoked_agent_certs
fn pair_720() { let _ = notification_policy_log::table.inner_join(server_license_assignments::table.on(true.into_sql::<Bool>())).select((notification_policy_log::id, server_license_assignments::id)); } // notification_policy_log x server_license_assignments
fn pair_721() { let _ = notification_policy_log::table.inner_join(server_mcp_settings::table.on(true.into_sql::<Bool>())).select((notification_policy_log::id, server_mcp_settings::server_id)); } // notification_policy_log x server_mcp_settings
fn pair_722() { let _ = notification_policy_log::table.inner_join(server_reconnect_otps::table.on(true.into_sql::<Bool>())).select((notification_policy_log::id, server_reconnect_otps::server_id)); } // notification_policy_log x server_reconnect_otps
fn pair_723() { let _ = notification_policy_log::table.inner_join(servers::table.on(true.into_sql::<Bool>())).select((notification_policy_log::id, servers::id)); } // notification_policy_log x servers
fn pair_724() { let _ = notification_policy_log::table.inner_join(telegram_link_tokens::table.on(true.into_sql::<Bool>())).select((notification_policy_log::id, telegram_link_tokens::id)); } // notification_policy_log x telegram_link_tokens
fn pair_725() { let _ = notification_policy_outbox::table.inner_join(notification_policy_rows::table.on(true.into_sql::<Bool>())).select((notification_policy_outbox::id, notification_policy_rows::cluster_id)); } // notification_policy_outbox x notification_policy_rows
fn pair_726() { let _ = notification_policy_outbox::table.inner_join(otps::table.on(true.into_sql::<Bool>())).select((notification_policy_outbox::id, otps::otp_type)); } // notification_policy_outbox x otps
fn pair_727() { let _ = notification_policy_outbox::table.inner_join(process_favorites::table.on(true.into_sql::<Bool>())).select((notification_policy_outbox::id, process_favorites::id)); } // notification_policy_outbox x process_favorites
fn pair_728() { let _ = notification_policy_outbox::table.inner_join(refresh_tokens::table.on(true.into_sql::<Bool>())).select((notification_policy_outbox::id, refresh_tokens::token)); } // notification_policy_outbox x refresh_tokens
fn pair_729() { let _ = notification_policy_outbox::table.inner_join(revoked_agent_certs::table.on(true.into_sql::<Bool>())).select((notification_policy_outbox::id, revoked_agent_certs::serial_hex)); } // notification_policy_outbox x revoked_agent_certs
fn pair_730() { let _ = notification_policy_outbox::table.inner_join(server_license_assignments::table.on(true.into_sql::<Bool>())).select((notification_policy_outbox::id, server_license_assignments::id)); } // notification_policy_outbox x server_license_assignments
fn pair_731() { let _ = notification_policy_outbox::table.inner_join(server_mcp_settings::table.on(true.into_sql::<Bool>())).select((notification_policy_outbox::id, server_mcp_settings::server_id)); } // notification_policy_outbox x server_mcp_settings
fn pair_732() { let _ = notification_policy_outbox::table.inner_join(server_reconnect_otps::table.on(true.into_sql::<Bool>())).select((notification_policy_outbox::id, server_reconnect_otps::server_id)); } // notification_policy_outbox x server_reconnect_otps
fn pair_733() { let _ = notification_policy_outbox::table.inner_join(servers::table.on(true.into_sql::<Bool>())).select((notification_policy_outbox::id, servers::id)); } // notification_policy_outbox x servers
fn pair_734() { let _ = notification_policy_outbox::table.inner_join(telegram_link_tokens::table.on(true.into_sql::<Bool>())).select((notification_policy_outbox::id, telegram_link_tokens::id)); } // notification_policy_outbox x telegram_link_tokens
fn pair_735() { let _ = notification_policy_rows::table.inner_join(otps::table.on(true.into_sql::<Bool>())).select((notification_policy_rows::cluster_id, otps::otp_type)); } // notification_policy_rows x otps
fn pair_736() { let _ = notification_policy_rows::table.inner_join(process_favorites::table.on(true.into_sql::<Bool>())).select((notification_policy_rows::cluster_id, process_favorites::id)); } // notification_policy_rows x process_favorites
fn pair_737() { let _ = notification_policy_rows::table.inner_join(refresh_tokens::table.on(true.into_sql::<Bool>())).select((notification_policy_rows::cluster_id, refresh_tokens::token)); } // notification_policy_rows x refresh_tokens
fn pair_738() { let _ = notification_policy_rows::table.inner_join(revoked_agent_certs::table.on(true.into_sql::<Bool>())).select((notification_policy_rows::cluster_id, revoked_agent_certs::serial_hex)); } // notification_policy_rows x revoked_agent_certs
fn pair_739() { let _ = notification_policy_rows::table.inner_join(server_license_assignments::table.on(true.into_sql::<Bool>())).select((notification_policy_rows::cluster_id, server_license_assignments::id)); } // notification_policy_rows x server_license_assignments
fn pair_740() { let _ = notification_policy_rows::table.inner_join(server_mcp_settings::table.on(true.into_sql::<Bool>())).select((notification_policy_rows::cluster_id, server_mcp_settings::server_id)); } // notification_policy_rows x server_mcp_settings
fn pair_741() { let _ = notification_policy_rows::table.inner_join(server_reconnect_otps::table.on(true.into_sql::<Bool>())).select((notification_policy_rows::cluster_id, server_reconnect_otps::server_id)); } // notification_policy_rows x server_reconnect_otps
fn pair_742() { let _ = notification_policy_rows::table.inner_join(servers::table.on(true.into_sql::<Bool>())).select((notification_policy_rows::cluster_id, servers::id)); } // notification_policy_rows x servers
fn pair_743() { let _ = notification_policy_rows::table.inner_join(telegram_link_tokens::table.on(true.into_sql::<Bool>())).select((notification_policy_rows::cluster_id, telegram_link_tokens::id)); } // notification_policy_rows x telegram_link_tokens
fn pair_744() { let _ = otps::table.inner_join(process_favorites::table.on(true.into_sql::<Bool>())).select((otps::otp_type, process_favorites::id)); } // otps x process_favorites
fn pair_745() { let _ = otps::table.inner_join(refresh_tokens::table.on(true.into_sql::<Bool>())).select((otps::otp_type, refresh_tokens::token)); } // otps x refresh_tokens
fn pair_746() { let _ = otps::table.inner_join(revoked_agent_certs::table.on(true.into_sql::<Bool>())).select((otps::otp_type, revoked_agent_certs::serial_hex)); } // otps x revoked_agent_certs
fn pair_747() { let _ = otps::table.inner_join(server_license_assignments::table.on(true.into_sql::<Bool>())).select((otps::otp_type, server_license_assignments::id)); } // otps x server_license_assignments
fn pair_748() { let _ = otps::table.inner_join(server_mcp_settings::table.on(true.into_sql::<Bool>())).select((otps::otp_type, server_mcp_settings::server_id)); } // otps x server_mcp_settings
fn pair_749() { let _ = otps::table.inner_join(server_reconnect_otps::table.on(true.into_sql::<Bool>())).select((otps::otp_type, server_reconnect_otps::server_id)); } // otps x server_reconnect_otps
fn pair_750() { let _ = otps::table.inner_join(servers::table.on(true.into_sql::<Bool>())).select((otps::otp_type, servers::id)); } // otps x servers
fn pair_751() { let _ = otps::table.inner_join(telegram_link_tokens::table.on(true.into_sql::<Bool>())).select((otps::otp_type, telegram_link_tokens::id)); } // otps x telegram_link_tokens
fn pair_752() { let _ = process_favorites::table.inner_join(refresh_tokens::table.on(true.into_sql::<Bool>())).select((process_favorites::id, refresh_tokens::token)); } // process_favorites x refresh_tokens
fn pair_753() { let _ = process_favorites::table.inner_join(revoked_agent_certs::table.on(true.into_sql::<Bool>())).select((process_favorites::id, revoked_agent_certs::serial_hex)); } // process_favorites x revoked_agent_certs
fn pair_754() { let _ = process_favorites::table.inner_join(server_license_assignments::table.on(true.into_sql::<Bool>())).select((process_favorites::id, server_license_assignments::id)); } // process_favorites x server_license_assignments
fn pair_755() { let _ = process_favorites::table.inner_join(server_mcp_settings::table.on(true.into_sql::<Bool>())).select((process_favorites::id, server_mcp_settings::server_id)); } // process_favorites x server_mcp_settings
fn pair_756() { let _ = process_favorites::table.inner_join(server_reconnect_otps::table.on(true.into_sql::<Bool>())).select((process_favorites::id, server_reconnect_otps::server_id)); } // process_favorites x server_reconnect_otps
fn pair_757() { let _ = process_favorites::table.inner_join(servers::table.on(true.into_sql::<Bool>())).select((process_favorites::id, servers::id)); } // process_favorites x servers
fn pair_758() { let _ = process_favorites::table.inner_join(telegram_link_tokens::table.on(true.into_sql::<Bool>())).select((process_favorites::id, telegram_link_tokens::id)); } // process_favorites x telegram_link_tokens
fn pair_759() { let _ = refresh_tokens::table.inner_join(revoked_agent_certs::table.on(true.into_sql::<Bool>())).select((refresh_tokens::token, revoked_agent_certs::serial_hex)); } // refresh_tokens x revoked_agent_certs
fn pair_760() { let _ = refresh_tokens::table.inner_join(server_license_assignments::table.on(true.into_sql::<Bool>())).select((refresh_tokens::token, server_license_assignments::id)); } // refresh_tokens x server_license_assignments
fn pair_761() { let _ = refresh_tokens::table.inner_join(server_mcp_settings::table.on(true.into_sql::<Bool>())).select((refresh_tokens::token, server_mcp_settings::server_id)); } // refresh_tokens x server_mcp_settings
fn pair_762() { let _ = refresh_tokens::table.inner_join(server_reconnect_otps::table.on(true.into_sql::<Bool>())).select((refresh_tokens::token, server_reconnect_otps::server_id)); } // refresh_tokens x server_reconnect_otps
fn pair_763() { let _ = refresh_tokens::table.inner_join(servers::table.on(true.into_sql::<Bool>())).select((refresh_tokens::token, servers::id)); } // refresh_tokens x servers
fn pair_764() { let _ = refresh_tokens::table.inner_join(telegram_link_tokens::table.on(true.into_sql::<Bool>())).select((refresh_tokens::token, telegram_link_tokens::id)); } // refresh_tokens x telegram_link_tokens
fn pair_765() { let _ = revoked_agent_certs::table.inner_join(server_license_assignments::table.on(true.into_sql::<Bool>())).select((revoked_agent_certs::serial_hex, server_license_assignments::id)); } // revoked_agent_certs x server_license_assignments
fn pair_766() { let _ = revoked_agent_certs::table.inner_join(server_mcp_settings::table.on(true.into_sql::<Bool>())).select((revoked_agent_certs::serial_hex, server_mcp_settings::server_id)); } // revoked_agent_certs x server_mcp_settings
fn pair_767() { let _ = revoked_agent_certs::table.inner_join(server_reconnect_otps::table.on(true.into_sql::<Bool>())).select((revoked_agent_certs::serial_hex, server_reconnect_otps::server_id)); } // revoked_agent_certs x server_reconnect_otps
fn pair_768() { let _ = revoked_agent_certs::table.inner_join(servers::table.on(true.into_sql::<Bool>())).select((revoked_agent_certs::serial_hex, servers::id)); } // revoked_agent_certs x servers
fn pair_769() { let _ = revoked_agent_certs::table.inner_join(telegram_link_tokens::table.on(true.into_sql::<Bool>())).select((revoked_agent_certs::serial_hex, telegram_link_tokens::id)); } // revoked_agent_certs x telegram_link_tokens
fn pair_770() { let _ = server_license_assignments::table.inner_join(server_mcp_settings::table.on(true.into_sql::<Bool>())).select((server_license_assignments::id, server_mcp_settings::server_id)); } // server_license_assignments x server_mcp_settings
fn pair_771() { let _ = server_license_assignments::table.inner_join(server_reconnect_otps::table.on(true.into_sql::<Bool>())).select((server_license_assignments::id, server_reconnect_otps::server_id)); } // server_license_assignments x server_reconnect_otps
fn pair_772() { let _ = server_license_assignments::table.inner_join(servers::table.on(true.into_sql::<Bool>())).select((server_license_assignments::id, servers::id)); } // server_license_assignments x servers
fn pair_773() { let _ = server_license_assignments::table.inner_join(telegram_link_tokens::table.on(true.into_sql::<Bool>())).select((server_license_assignments::id, telegram_link_tokens::id)); } // server_license_assignments x telegram_link_tokens
fn pair_774() { let _ = server_mcp_settings::table.inner_join(server_reconnect_otps::table.on(true.into_sql::<Bool>())).select((server_mcp_settings::server_id, server_reconnect_otps::server_id)); } // server_mcp_settings x server_reconnect_otps
fn pair_775() { let _ = server_mcp_settings::table.inner_join(servers::table.on(true.into_sql::<Bool>())).select((server_mcp_settings::server_id, servers::id)); } // server_mcp_settings x servers
fn pair_776() { let _ = server_mcp_settings::table.inner_join(telegram_link_tokens::table.on(true.into_sql::<Bool>())).select((server_mcp_settings::server_id, telegram_link_tokens::id)); } // server_mcp_settings x telegram_link_tokens
fn pair_777() { let _ = server_reconnect_otps::table.inner_join(servers::table.on(true.into_sql::<Bool>())).select((server_reconnect_otps::server_id, servers::id)); } // server_reconnect_otps x servers
fn pair_778() { let _ = server_reconnect_otps::table.inner_join(telegram_link_tokens::table.on(true.into_sql::<Bool>())).select((server_reconnect_otps::server_id, telegram_link_tokens::id)); } // server_reconnect_otps x telegram_link_tokens
fn pair_779() { let _ = servers::table.inner_join(telegram_link_tokens::table.on(true.into_sql::<Bool>())).select((servers::id, telegram_link_tokens::id)); } // servers x telegram_link_tokens
fn cpair_780() { let _ = catalog::pg_class::table.inner_join(catalog::pg_index::table.on(true.into_sql::<Bool>())).select((catalog::pg_class::oid, catalog::pg_index::indexrelid)); } // pg_class x pg_index
fn cpair_781() { let _ = catalog::pg_class::table.inner_join(catalog::pg_indexes::table.on(true.into_sql::<Bool>())).select((catalog::pg_class::oid, catalog::pg_indexes::schemaname)); } // pg_class x pg_indexes
fn cpair_782() { let _ = catalog::pg_class::table.inner_join(catalog::pg_inherits::table.on(true.into_sql::<Bool>())).select((catalog::pg_class::oid, catalog::pg_inherits::inhrelid)); } // pg_class x pg_inherits
fn cpair_783() { let _ = catalog::pg_class::table.inner_join(catalog::pg_extension::table.on(true.into_sql::<Bool>())).select((catalog::pg_class::oid, catalog::pg_extension::oid)); } // pg_class x pg_extension
fn cpair_784() { let _ = catalog::pg_class::table.inner_join(catalog::columns::table.on(true.into_sql::<Bool>())).select((catalog::pg_class::oid, catalog::columns::table_catalog)); } // pg_class x information_schema.columns
fn cpair_785() { let _ = catalog::pg_index::table.inner_join(catalog::pg_indexes::table.on(true.into_sql::<Bool>())).select((catalog::pg_index::indexrelid, catalog::pg_indexes::schemaname)); } // pg_index x pg_indexes
fn cpair_786() { let _ = catalog::pg_index::table.inner_join(catalog::pg_inherits::table.on(true.into_sql::<Bool>())).select((catalog::pg_index::indexrelid, catalog::pg_inherits::inhrelid)); } // pg_index x pg_inherits
fn cpair_787() { let _ = catalog::pg_index::table.inner_join(catalog::pg_extension::table.on(true.into_sql::<Bool>())).select((catalog::pg_index::indexrelid, catalog::pg_extension::oid)); } // pg_index x pg_extension
fn cpair_788() { let _ = catalog::pg_index::table.inner_join(catalog::columns::table.on(true.into_sql::<Bool>())).select((catalog::pg_index::indexrelid, catalog::columns::table_catalog)); } // pg_index x information_schema.columns
fn cpair_789() { let _ = catalog::pg_indexes::table.inner_join(catalog::pg_inherits::table.on(true.into_sql::<Bool>())).select((catalog::pg_indexes::schemaname, catalog::pg_inherits::inhrelid)); } // pg_indexes x pg_inherits
fn cpair_790() { let _ = catalog::pg_indexes::table.inner_join(catalog::pg_extension::table.on(true.into_sql::<Bool>())).select((catalog::pg_indexes::schemaname, catalog::pg_extension::oid)); } // pg_indexes x pg_extension
fn cpair_791() { let _ = catalog::pg_indexes::table.inner_join(catalog::columns::table.on(true.into_sql::<Bool>())).select((catalog::pg_indexes::schemaname, catalog::columns::table_catalog)); } // pg_indexes x information_schema.columns
fn cpair_792() { let _ = catalog::pg_inherits::table.inner_join(catalog::pg_extension::table.on(true.into_sql::<Bool>())).select((catalog::pg_inherits::inhrelid, catalog::pg_extension::oid)); } // pg_inherits x pg_extension
fn cpair_793() { let _ = catalog::pg_inherits::table.inner_join(catalog::columns::table.on(true.into_sql::<Bool>())).select((catalog::pg_inherits::inhrelid, catalog::columns::table_catalog)); } // pg_inherits x information_schema.columns
fn cpair_794() { let _ = catalog::pg_extension::table.inner_join(catalog::columns::table.on(true.into_sql::<Bool>())).select((catalog::pg_extension::oid, catalog::columns::table_catalog)); } // pg_extension x information_schema.columns
}

#[test]
fn every_pair_and_every_foreign_key_join_builds() {
    // the functions above are the test: they are compiled; this body only records how many there are
    assert_eq!(795, 780 + 15);
}
