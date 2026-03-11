using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Vezha.Infrastructure.Data.Migrations;

/// <inheritdoc />
public partial class AddMissingColumnsAndInvitations : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        // Add missing columns to clusters
        migrationBuilder.AddColumn<bool>(
            name: "global_incident_notify_all",
            table: "clusters",
            type: "boolean",
            nullable: false,
            defaultValue: false);

        migrationBuilder.AddColumn<string>(
            name: "ip_mismatch_policy",
            table: "clusters",
            type: "text",
            nullable: false,
            defaultValue: "Allow");

        // Add missing columns to servers
        migrationBuilder.AddColumn<string>(
            name: "observed_ip",
            table: "servers",
            type: "character varying(45)",
            maxLength: 45,
            nullable: true);

        migrationBuilder.AddColumn<string>(
            name: "agent_public_ip",
            table: "servers",
            type: "character varying(45)",
            maxLength: 45,
            nullable: true);

        migrationBuilder.AddColumn<DateTime>(
            name: "last_seen_at",
            table: "servers",
            type: "timestamp with time zone",
            nullable: true);

        // Create cluster_invitations table
        migrationBuilder.CreateTable(
            name: "cluster_invitations",
            columns: table => new
            {
                id = table.Column<Guid>(type: "uuid", nullable: false),
                cluster_id = table.Column<Guid>(type: "uuid", nullable: false),
                email = table.Column<string>(
                    type: "character varying(255)", maxLength: 255, nullable: false),
                role = table.Column<string>(type: "text", nullable: false),
                invited_by_user_id = table.Column<Guid>(type: "uuid", nullable: false),
                created_at = table.Column<DateTime>(
                    type: "timestamp with time zone", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_cluster_invitations", x => x.id);
                table.ForeignKey(
                    name: "FK_cluster_invitations_clusters_cluster_id",
                    column: x => x.cluster_id,
                    principalTable: "clusters",
                    principalColumn: "id",
                    onDelete: ReferentialAction.Cascade);
                table.ForeignKey(
                    name: "FK_cluster_invitations_users_invited_by_user_id",
                    column: x => x.invited_by_user_id,
                    principalTable: "users",
                    principalColumn: "id",
                    onDelete: ReferentialAction.Cascade);
            });

        migrationBuilder.CreateIndex(
            name: "IX_cluster_invitations_cluster_id_email",
            table: "cluster_invitations",
            columns: new[] { "cluster_id", "email" },
            unique: true);

        migrationBuilder.CreateIndex(
            name: "IX_cluster_invitations_invited_by_user_id",
            table: "cluster_invitations",
            column: "invited_by_user_id");
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(name: "cluster_invitations");

        migrationBuilder.DropColumn(name: "global_incident_notify_all", table: "clusters");
        migrationBuilder.DropColumn(name: "ip_mismatch_policy", table: "clusters");

        migrationBuilder.DropColumn(name: "observed_ip", table: "servers");
        migrationBuilder.DropColumn(name: "agent_public_ip", table: "servers");
        migrationBuilder.DropColumn(name: "last_seen_at", table: "servers");
    }
}
