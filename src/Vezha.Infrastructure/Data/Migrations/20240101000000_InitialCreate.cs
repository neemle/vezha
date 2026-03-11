using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Vezha.Infrastructure.Data.Migrations;

/// <inheritdoc />
public partial class InitialCreate : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "users",
            columns: table => new
            {
                id = table.Column<Guid>(type: "uuid", nullable: false),
                email = table.Column<string>(type: "character varying(255)", maxLength: 255, nullable: false),
                password_hash = table.Column<string>(type: "text", nullable: false),
                name = table.Column<string>(type: "character varying(255)", maxLength: 255, nullable: false),
                is_platform_admin = table.Column<bool>(type: "boolean", nullable: false),
                license_level = table.Column<string>(type: "text", nullable: false),
                license_expires_at = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                platform_paused = table.Column<bool>(type: "boolean", nullable: false),
                ip_mismatch_policy = table.Column<string>(type: "text", nullable: false),
                created_at = table.Column<DateTime>(type: "timestamp with time zone", nullable: false),
                updated_at = table.Column<DateTime>(type: "timestamp with time zone", nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_users", x => x.id);
            });

        migrationBuilder.CreateTable(
            name: "clusters",
            columns: table => new
            {
                id = table.Column<Guid>(type: "uuid", nullable: false),
                owner_id = table.Column<Guid>(type: "uuid", nullable: false),
                name = table.Column<string>(type: "character varying(255)", maxLength: 255, nullable: false),
                offline_threshold_seconds = table.Column<int>(type: "integer", nullable: false, defaultValue: 60),
                metric_window_config = table.Column<string>(type: "jsonb", nullable: true),
                selected_charts = table.Column<string>(type: "jsonb", nullable: true),
                created_at = table.Column<DateTime>(type: "timestamp with time zone", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_clusters", x => x.id);
                table.ForeignKey(
                    name: "FK_clusters_users_owner_id",
                    column: x => x.owner_id,
                    principalTable: "users",
                    principalColumn: "id",
                    onDelete: ReferentialAction.Cascade);
            });

        migrationBuilder.CreateTable(
            name: "servers",
            columns: table => new
            {
                id = table.Column<Guid>(type: "uuid", nullable: false),
                cluster_id = table.Column<Guid>(type: "uuid", nullable: false),
                name = table.Column<string>(type: "character varying(255)", maxLength: 255, nullable: false),
                hostname = table.Column<string>(type: "character varying(255)", maxLength: 255, nullable: true),
                os = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                pinned_ip = table.Column<string>(type: "character varying(45)", maxLength: 45, nullable: true),
                platform_paused = table.Column<bool>(type: "boolean", nullable: false),
                ingest_mode = table.Column<string>(type: "text", nullable: false),
                created_at = table.Column<DateTime>(type: "timestamp with time zone", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_servers", x => x.id);
                table.ForeignKey(
                    name: "FK_servers_clusters_cluster_id",
                    column: x => x.cluster_id,
                    principalTable: "clusters",
                    principalColumn: "id",
                    onDelete: ReferentialAction.Cascade);
            });

        migrationBuilder.CreateTable(
            name: "cluster_access_grants",
            columns: table => new
            {
                id = table.Column<Guid>(type: "uuid", nullable: false),
                cluster_id = table.Column<Guid>(type: "uuid", nullable: false),
                user_id = table.Column<Guid>(type: "uuid", nullable: false),
                role = table.Column<string>(type: "text", nullable: false),
                created_at = table.Column<DateTime>(type: "timestamp with time zone", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_cluster_access_grants", x => x.id);
                table.ForeignKey(
                    name: "FK_cluster_access_grants_clusters_cluster_id",
                    column: x => x.cluster_id,
                    principalTable: "clusters",
                    principalColumn: "id",
                    onDelete: ReferentialAction.Cascade);
                table.ForeignKey(
                    name: "FK_cluster_access_grants_users_user_id",
                    column: x => x.user_id,
                    principalTable: "users",
                    principalColumn: "id",
                    onDelete: ReferentialAction.Cascade);
            });

        migrationBuilder.CreateTable(
            name: "enrollment_otps",
            columns: table => new
            {
                id = table.Column<Guid>(type: "uuid", nullable: false),
                cluster_id = table.Column<Guid>(type: "uuid", nullable: false),
                server_id = table.Column<Guid>(type: "uuid", nullable: true),
                otp_hash = table.Column<string>(type: "text", nullable: false),
                type = table.Column<string>(type: "text", nullable: false),
                expires_at = table.Column<DateTime>(type: "timestamp with time zone", nullable: false),
                used_at = table.Column<DateTime>(type: "timestamp with time zone", nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_enrollment_otps", x => x.id);
                table.ForeignKey(
                    name: "FK_enrollment_otps_clusters_cluster_id",
                    column: x => x.cluster_id,
                    principalTable: "clusters",
                    principalColumn: "id",
                    onDelete: ReferentialAction.Cascade);
                table.ForeignKey(
                    name: "FK_enrollment_otps_servers_server_id",
                    column: x => x.server_id,
                    principalTable: "servers",
                    principalColumn: "id");
            });

        migrationBuilder.CreateTable(
            name: "server_certificates",
            columns: table => new
            {
                id = table.Column<Guid>(type: "uuid", nullable: false),
                server_id = table.Column<Guid>(type: "uuid", nullable: false),
                serial = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                not_before = table.Column<DateTime>(type: "timestamp with time zone", nullable: false),
                not_after = table.Column<DateTime>(type: "timestamp with time zone", nullable: false),
                revoked_at = table.Column<DateTime>(type: "timestamp with time zone", nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_server_certificates", x => x.id);
                table.ForeignKey(
                    name: "FK_server_certificates_servers_server_id",
                    column: x => x.server_id,
                    principalTable: "servers",
                    principalColumn: "id",
                    onDelete: ReferentialAction.Cascade);
            });

        migrationBuilder.CreateTable(
            name: "alert_rules",
            columns: table => new
            {
                id = table.Column<Guid>(type: "uuid", nullable: false),
                user_id = table.Column<Guid>(type: "uuid", nullable: false),
                cluster_id = table.Column<Guid>(type: "uuid", nullable: false),
                metric_key = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                dimension_filter = table.Column<string>(type: "jsonb", nullable: true),
                comparator = table.Column<string>(type: "text", nullable: false),
                warn_enabled = table.Column<bool>(type: "boolean", nullable: false),
                warn_threshold = table.Column<double>(type: "double precision", nullable: true),
                crit_enabled = table.Column<bool>(type: "boolean", nullable: false),
                crit_threshold = table.Column<double>(type: "double precision", nullable: true),
                cooldown_seconds = table.Column<int>(type: "integer", nullable: false, defaultValue: 300),
                channels = table.Column<string>(type: "jsonb", nullable: true),
                target_user_id = table.Column<Guid>(type: "uuid", nullable: true),
                created_at = table.Column<DateTime>(type: "timestamp with time zone", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_alert_rules", x => x.id);
                table.ForeignKey(
                    name: "FK_alert_rules_clusters_cluster_id",
                    column: x => x.cluster_id,
                    principalTable: "clusters",
                    principalColumn: "id",
                    onDelete: ReferentialAction.Cascade);
                table.ForeignKey(
                    name: "FK_alert_rules_users_user_id",
                    column: x => x.user_id,
                    principalTable: "users",
                    principalColumn: "id",
                    onDelete: ReferentialAction.Cascade);
                table.ForeignKey(
                    name: "FK_alert_rules_users_target_user_id",
                    column: x => x.target_user_id,
                    principalTable: "users",
                    principalColumn: "id",
                    onDelete: ReferentialAction.SetNull);
            });

        migrationBuilder.CreateTable(
            name: "incidents",
            columns: table => new
            {
                id = table.Column<Guid>(type: "uuid", nullable: false),
                cluster_id = table.Column<Guid>(type: "uuid", nullable: false),
                server_id = table.Column<Guid>(type: "uuid", nullable: true),
                type = table.Column<string>(type: "text", nullable: false),
                severity = table.Column<string>(type: "text", nullable: false),
                is_global = table.Column<bool>(type: "boolean", nullable: false),
                started_at = table.Column<DateTime>(type: "timestamp with time zone", nullable: false),
                ended_at = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                metadata = table.Column<string>(type: "jsonb", nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_incidents", x => x.id);
                table.ForeignKey(
                    name: "FK_incidents_clusters_cluster_id",
                    column: x => x.cluster_id,
                    principalTable: "clusters",
                    principalColumn: "id",
                    onDelete: ReferentialAction.Cascade);
                table.ForeignKey(
                    name: "FK_incidents_servers_server_id",
                    column: x => x.server_id,
                    principalTable: "servers",
                    principalColumn: "id");
            });

        migrationBuilder.CreateTable(
            name: "incident_events",
            columns: table => new
            {
                id = table.Column<Guid>(type: "uuid", nullable: false),
                incident_id = table.Column<Guid>(type: "uuid", nullable: false),
                event_type = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                message = table.Column<string>(type: "text", nullable: false),
                created_at = table.Column<DateTime>(type: "timestamp with time zone", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_incident_events", x => x.id);
                table.ForeignKey(
                    name: "FK_incident_events_incidents_incident_id",
                    column: x => x.incident_id,
                    principalTable: "incidents",
                    principalColumn: "id",
                    onDelete: ReferentialAction.Cascade);
            });

        migrationBuilder.CreateTable(
            name: "notification_channels",
            columns: table => new
            {
                id = table.Column<Guid>(type: "uuid", nullable: false),
                user_id = table.Column<Guid>(type: "uuid", nullable: false),
                type = table.Column<string>(type: "text", nullable: false),
                config = table.Column<string>(type: "jsonb", nullable: true),
                verified = table.Column<bool>(type: "boolean", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_notification_channels", x => x.id);
                table.ForeignKey(
                    name: "FK_notification_channels_users_user_id",
                    column: x => x.user_id,
                    principalTable: "users",
                    principalColumn: "id",
                    onDelete: ReferentialAction.Cascade);
            });

        migrationBuilder.CreateTable(
            name: "telegram_link_tokens",
            columns: table => new
            {
                id = table.Column<Guid>(type: "uuid", nullable: false),
                user_id = table.Column<Guid>(type: "uuid", nullable: false),
                token = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                expires_at = table.Column<DateTime>(type: "timestamp with time zone", nullable: false),
                used_at = table.Column<DateTime>(type: "timestamp with time zone", nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_telegram_link_tokens", x => x.id);
                table.ForeignKey(
                    name: "FK_telegram_link_tokens_users_user_id",
                    column: x => x.user_id,
                    principalTable: "users",
                    principalColumn: "id",
                    onDelete: ReferentialAction.Cascade);
            });

        migrationBuilder.CreateTable(
            name: "audit_log",
            columns: table => new
            {
                id = table.Column<Guid>(type: "uuid", nullable: false),
                cluster_id = table.Column<Guid>(type: "uuid", nullable: false),
                actor_type = table.Column<string>(type: "text", nullable: false),
                actor_id = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                action = table.Column<string>(type: "text", nullable: false),
                resource_type = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                resource_id = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                metadata = table.Column<string>(type: "jsonb", nullable: true),
                ip = table.Column<string>(type: "character varying(45)", maxLength: 45, nullable: true),
                created_at = table.Column<DateTime>(type: "timestamp with time zone", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_audit_log", x => x.id);
            });

        migrationBuilder.CreateTable(
            name: "geo_blocks",
            columns: table => new
            {
                id = table.Column<Guid>(type: "uuid", nullable: false),
                user_id = table.Column<Guid>(type: "uuid", nullable: false),
                level = table.Column<string>(type: "text", nullable: false),
                code = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                created_at = table.Column<DateTime>(type: "timestamp with time zone", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_geo_blocks", x => x.id);
                table.ForeignKey(
                    name: "FK_geo_blocks_users_user_id",
                    column: x => x.user_id,
                    principalTable: "users",
                    principalColumn: "id",
                    onDelete: ReferentialAction.Cascade);
            });

        // Indexes
        migrationBuilder.CreateIndex(name: "IX_users_email", table: "users", column: "email", unique: true);
        migrationBuilder.CreateIndex(name: "IX_clusters_owner_id", table: "clusters", column: "owner_id");
        migrationBuilder.CreateIndex(name: "IX_servers_cluster_id", table: "servers", column: "cluster_id");
        migrationBuilder.CreateIndex(name: "IX_cluster_access_grants_cluster_id_user_id", table: "cluster_access_grants", columns: new[] { "cluster_id", "user_id" }, unique: true);
        migrationBuilder.CreateIndex(name: "IX_cluster_access_grants_user_id", table: "cluster_access_grants", column: "user_id");
        migrationBuilder.CreateIndex(name: "IX_enrollment_otps_cluster_id", table: "enrollment_otps", column: "cluster_id");
        migrationBuilder.CreateIndex(name: "IX_enrollment_otps_server_id", table: "enrollment_otps", column: "server_id");
        migrationBuilder.CreateIndex(name: "IX_server_certificates_server_id", table: "server_certificates", column: "server_id");
        migrationBuilder.CreateIndex(name: "IX_alert_rules_cluster_id", table: "alert_rules", column: "cluster_id");
        migrationBuilder.CreateIndex(name: "IX_alert_rules_user_id", table: "alert_rules", column: "user_id");
        migrationBuilder.CreateIndex(name: "IX_alert_rules_target_user_id", table: "alert_rules", column: "target_user_id");
        migrationBuilder.CreateIndex(name: "IX_incidents_cluster_id", table: "incidents", column: "cluster_id");
        migrationBuilder.CreateIndex(name: "IX_incidents_server_id", table: "incidents", column: "server_id");
        migrationBuilder.CreateIndex(name: "IX_incident_events_incident_id", table: "incident_events", column: "incident_id");
        migrationBuilder.CreateIndex(name: "IX_notification_channels_user_id", table: "notification_channels", column: "user_id");
        migrationBuilder.CreateIndex(name: "IX_telegram_link_tokens_user_id", table: "telegram_link_tokens", column: "user_id");
        migrationBuilder.CreateIndex(name: "IX_audit_log_cluster_id", table: "audit_log", column: "cluster_id");
        migrationBuilder.CreateIndex(name: "IX_audit_log_created_at", table: "audit_log", column: "created_at");
        migrationBuilder.CreateIndex(name: "IX_geo_blocks_user_id", table: "geo_blocks", column: "user_id");
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(name: "geo_blocks");
        migrationBuilder.DropTable(name: "audit_log");
        migrationBuilder.DropTable(name: "telegram_link_tokens");
        migrationBuilder.DropTable(name: "notification_channels");
        migrationBuilder.DropTable(name: "incident_events");
        migrationBuilder.DropTable(name: "incidents");
        migrationBuilder.DropTable(name: "alert_rules");
        migrationBuilder.DropTable(name: "server_certificates");
        migrationBuilder.DropTable(name: "enrollment_otps");
        migrationBuilder.DropTable(name: "cluster_access_grants");
        migrationBuilder.DropTable(name: "servers");
        migrationBuilder.DropTable(name: "clusters");
        migrationBuilder.DropTable(name: "users");
    }
}
