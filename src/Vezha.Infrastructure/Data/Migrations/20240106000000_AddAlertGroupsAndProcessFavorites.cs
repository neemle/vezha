using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Vezha.Infrastructure.Data.Migrations;

/// <inheritdoc />
public partial class AddAlertGroupsAndProcessFavorites : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "alert_rule_groups",
            columns: table => new
            {
                id = table.Column<Guid>(type: "uuid", nullable: false),
                user_id = table.Column<Guid>(type: "uuid", nullable: false),
                cluster_id = table.Column<Guid>(type: "uuid", nullable: false),
                name = table.Column<string>(
                    type: "character varying(255)", maxLength: 255, nullable: false),
                cooldown_seconds = table.Column<int>(
                    type: "integer", nullable: false, defaultValue: 300),
                channels = table.Column<string>(
                    type: "jsonb", nullable: true),
                created_at = table.Column<DateTime>(
                    type: "timestamp with time zone", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_alert_rule_groups", x => x.id);
                table.ForeignKey(
                    name: "FK_alert_rule_groups_users_user_id",
                    column: x => x.user_id,
                    principalTable: "users",
                    principalColumn: "id",
                    onDelete: ReferentialAction.Cascade);
                table.ForeignKey(
                    name: "FK_alert_rule_groups_clusters_cluster_id",
                    column: x => x.cluster_id,
                    principalTable: "clusters",
                    principalColumn: "id",
                    onDelete: ReferentialAction.Cascade);
            });

        migrationBuilder.CreateIndex(
            name: "IX_alert_rule_groups_user_id",
            table: "alert_rule_groups",
            column: "user_id");

        migrationBuilder.CreateIndex(
            name: "IX_alert_rule_groups_cluster_id",
            table: "alert_rule_groups",
            column: "cluster_id");

        migrationBuilder.CreateTable(
            name: "process_favorites",
            columns: table => new
            {
                id = table.Column<Guid>(type: "uuid", nullable: false),
                user_id = table.Column<Guid>(type: "uuid", nullable: false),
                cluster_id = table.Column<Guid>(type: "uuid", nullable: false),
                cmdline_pattern = table.Column<string>(
                    type: "character varying(512)", maxLength: 512, nullable: false),
                display_name = table.Column<string>(
                    type: "character varying(255)", maxLength: 255, nullable: false),
                created_at = table.Column<DateTime>(
                    type: "timestamp with time zone", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_process_favorites", x => x.id);
                table.ForeignKey(
                    name: "FK_process_favorites_users_user_id",
                    column: x => x.user_id,
                    principalTable: "users",
                    principalColumn: "id",
                    onDelete: ReferentialAction.Cascade);
                table.ForeignKey(
                    name: "FK_process_favorites_clusters_cluster_id",
                    column: x => x.cluster_id,
                    principalTable: "clusters",
                    principalColumn: "id",
                    onDelete: ReferentialAction.Cascade);
            });

        migrationBuilder.CreateIndex(
            name: "IX_process_favorites_user_id",
            table: "process_favorites",
            column: "user_id");

        migrationBuilder.CreateIndex(
            name: "IX_process_favorites_cluster_id_cmdline_pattern",
            table: "process_favorites",
            columns: new[] { "cluster_id", "cmdline_pattern" },
            unique: true);

        migrationBuilder.AddColumn<Guid>(
            name: "group_id",
            table: "alert_rules",
            type: "uuid",
            nullable: true);

        migrationBuilder.CreateIndex(
            name: "IX_alert_rules_group_id",
            table: "alert_rules",
            column: "group_id");

        migrationBuilder.AddForeignKey(
            name: "FK_alert_rules_alert_rule_groups_group_id",
            table: "alert_rules",
            column: "group_id",
            principalTable: "alert_rule_groups",
            principalColumn: "id",
            onDelete: ReferentialAction.SetNull);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropForeignKey(
            name: "FK_alert_rules_alert_rule_groups_group_id",
            table: "alert_rules");

        migrationBuilder.DropIndex(
            name: "IX_alert_rules_group_id",
            table: "alert_rules");

        migrationBuilder.DropColumn(
            name: "group_id",
            table: "alert_rules");

        migrationBuilder.DropTable(name: "process_favorites");
        migrationBuilder.DropTable(name: "alert_rule_groups");
    }
}
