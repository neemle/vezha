using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Vezha.Infrastructure.Data.Migrations;

/// <inheritdoc />
public partial class AddLicenseBillingSystem : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "licenses",
            columns: table => new
            {
                id = table.Column<Guid>(type: "uuid", nullable: false),
                customer_id = table.Column<Guid>(type: "uuid", nullable: false),
                level = table.Column<string>(type: "text", nullable: false),
                start_date = table.Column<DateOnly>(type: "date", nullable: false),
                duration_months = table.Column<int>(type: "integer", nullable: false),
                end_date = table.Column<DateOnly>(type: "date", nullable: false),
                paused_at = table.Column<DateTime>(
                    type: "timestamp with time zone", nullable: true),
                pause_reason = table.Column<string>(
                    type: "character varying(500)", maxLength: 500, nullable: true),
                created_by_user_id = table.Column<Guid>(type: "uuid", nullable: false),
                created_at = table.Column<DateTime>(
                    type: "timestamp with time zone", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_licenses", x => x.id);
                table.ForeignKey(
                    name: "FK_licenses_customers_customer_id",
                    column: x => x.customer_id,
                    principalTable: "customers",
                    principalColumn: "id",
                    onDelete: ReferentialAction.Cascade);
                table.ForeignKey(
                    name: "FK_licenses_users_created_by_user_id",
                    column: x => x.created_by_user_id,
                    principalTable: "users",
                    principalColumn: "id",
                    onDelete: ReferentialAction.Cascade);
            });

        migrationBuilder.CreateIndex(
            name: "IX_licenses_customer_id",
            table: "licenses",
            column: "customer_id");

        migrationBuilder.CreateTable(
            name: "server_license_assignments",
            columns: table => new
            {
                id = table.Column<Guid>(type: "uuid", nullable: false),
                server_id = table.Column<Guid>(type: "uuid", nullable: false),
                license_id = table.Column<Guid>(type: "uuid", nullable: false),
                activates_at = table.Column<DateOnly>(type: "date", nullable: false),
                deactivated_at = table.Column<DateOnly>(type: "date", nullable: true),
                is_pending = table.Column<bool>(type: "boolean", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_server_license_assignments", x => x.id);
                table.ForeignKey(
                    name: "FK_server_license_assignments_servers_server_id",
                    column: x => x.server_id,
                    principalTable: "servers",
                    principalColumn: "id",
                    onDelete: ReferentialAction.Cascade);
                table.ForeignKey(
                    name: "FK_server_license_assignments_licenses_license_id",
                    column: x => x.license_id,
                    principalTable: "licenses",
                    principalColumn: "id",
                    onDelete: ReferentialAction.Cascade);
            });

        migrationBuilder.CreateIndex(
            name: "IX_server_license_assignments_server_id",
            table: "server_license_assignments",
            column: "server_id");

        migrationBuilder.CreateIndex(
            name: "IX_server_license_assignments_license_id",
            table: "server_license_assignments",
            column: "license_id");

        migrationBuilder.CreateTable(
            name: "daily_license_logs",
            columns: table => new
            {
                id = table.Column<Guid>(type: "uuid", nullable: false),
                server_id = table.Column<Guid>(type: "uuid", nullable: false),
                license_id = table.Column<Guid>(type: "uuid", nullable: true),
                date = table.Column<DateOnly>(type: "date", nullable: false),
                level = table.Column<string>(type: "text", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_daily_license_logs", x => x.id);
                table.ForeignKey(
                    name: "FK_daily_license_logs_servers_server_id",
                    column: x => x.server_id,
                    principalTable: "servers",
                    principalColumn: "id",
                    onDelete: ReferentialAction.Cascade);
                table.ForeignKey(
                    name: "FK_daily_license_logs_licenses_license_id",
                    column: x => x.license_id,
                    principalTable: "licenses",
                    principalColumn: "id",
                    onDelete: ReferentialAction.SetNull);
            });

        migrationBuilder.CreateIndex(
            name: "IX_daily_license_logs_server_id_date",
            table: "daily_license_logs",
            columns: new[] { "server_id", "date" },
            unique: true);

        migrationBuilder.CreateIndex(
            name: "IX_daily_license_logs_license_id",
            table: "daily_license_logs",
            column: "license_id");
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(name: "daily_license_logs");
        migrationBuilder.DropTable(name: "server_license_assignments");
        migrationBuilder.DropTable(name: "licenses");
    }
}
