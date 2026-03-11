using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Vezha.Infrastructure.Data.Migrations;

/// <inheritdoc />
public partial class AddCustomerTable : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        // Create customers table
        migrationBuilder.CreateTable(
            name: "customers",
            columns: table => new
            {
                id = table.Column<Guid>(type: "uuid", nullable: false),
                name = table.Column<string>(
                    type: "character varying(255)", maxLength: 255, nullable: false),
                license_level = table.Column<string>(type: "text", nullable: false),
                license_expires_at = table.Column<DateTime>(
                    type: "timestamp with time zone", nullable: true),
                platform_paused = table.Column<bool>(
                    type: "boolean", nullable: false, defaultValue: false),
                created_at = table.Column<DateTime>(
                    type: "timestamp with time zone", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_customers", x => x.id);
            });

        // Migrate existing users: create a customer per user that has
        // license data, then link users to their customer
        migrationBuilder.Sql(@"
            INSERT INTO customers (id, name, license_level, license_expires_at, platform_paused, created_at)
            SELECT gen_random_uuid(), u.name, u.license_level,
                   u.license_expires_at, u.platform_paused, u.created_at
            FROM users u;
        ");

        // Add customer_id column to users (nullable initially for migration)
        migrationBuilder.AddColumn<Guid>(
            name: "customer_id",
            table: "users",
            type: "uuid",
            nullable: true);

        // Link each user to the customer created from their data (match by name + created_at)
        migrationBuilder.Sql(@"
            UPDATE users u
            SET customer_id = c.id
            FROM customers c
            WHERE c.name = u.name AND c.created_at = u.created_at;
        ");

        // Make customer_id non-nullable now that all rows are populated
        migrationBuilder.AlterColumn<Guid>(
            name: "customer_id",
            table: "users",
            type: "uuid",
            nullable: false,
            oldClrType: typeof(Guid),
            oldType: "uuid",
            oldNullable: true);

        // Drop old license/pause columns from users
        migrationBuilder.DropColumn(name: "license_level", table: "users");
        migrationBuilder.DropColumn(name: "license_expires_at", table: "users");
        migrationBuilder.DropColumn(name: "platform_paused", table: "users");
        migrationBuilder.DropColumn(name: "ip_mismatch_policy", table: "users");

        // Add FK and index for users.customer_id
        migrationBuilder.CreateIndex(
            name: "IX_users_customer_id",
            table: "users",
            column: "customer_id");

        migrationBuilder.AddForeignKey(
            name: "FK_users_customers_customer_id",
            table: "users",
            column: "customer_id",
            principalTable: "customers",
            principalColumn: "id",
            onDelete: ReferentialAction.Cascade);

        // Migrate geo_blocks from user_id to customer_id
        migrationBuilder.AddColumn<Guid>(
            name: "customer_id",
            table: "geo_blocks",
            type: "uuid",
            nullable: true);

        migrationBuilder.Sql(@"
            UPDATE geo_blocks g
            SET customer_id = u.customer_id
            FROM users u
            WHERE u.id = g.user_id;
        ");

        migrationBuilder.AlterColumn<Guid>(
            name: "customer_id",
            table: "geo_blocks",
            type: "uuid",
            nullable: false,
            oldClrType: typeof(Guid),
            oldType: "uuid",
            oldNullable: true);

        // Drop old FK and column
        migrationBuilder.DropForeignKey(
            name: "FK_geo_blocks_users_user_id",
            table: "geo_blocks");

        migrationBuilder.DropIndex(
            name: "IX_geo_blocks_user_id",
            table: "geo_blocks");

        migrationBuilder.DropColumn(name: "user_id", table: "geo_blocks");

        // Add new FK and index for geo_blocks.customer_id
        migrationBuilder.CreateIndex(
            name: "IX_geo_blocks_customer_id",
            table: "geo_blocks",
            column: "customer_id");

        migrationBuilder.AddForeignKey(
            name: "FK_geo_blocks_customers_customer_id",
            table: "geo_blocks",
            column: "customer_id",
            principalTable: "customers",
            principalColumn: "id",
            onDelete: ReferentialAction.Cascade);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        // Restore user_id on geo_blocks
        migrationBuilder.AddColumn<Guid>(
            name: "user_id",
            table: "geo_blocks",
            type: "uuid",
            nullable: false,
            defaultValue: Guid.Empty);

        // Best-effort reverse: pick first user per customer
        migrationBuilder.Sql(@"
            UPDATE geo_blocks g
            SET user_id = (
                SELECT u.id FROM users u WHERE u.customer_id = g.customer_id LIMIT 1
            );
        ");

        migrationBuilder.DropForeignKey(
            name: "FK_geo_blocks_customers_customer_id",
            table: "geo_blocks");
        migrationBuilder.DropIndex(
            name: "IX_geo_blocks_customer_id",
            table: "geo_blocks");
        migrationBuilder.DropColumn(name: "customer_id", table: "geo_blocks");

        migrationBuilder.CreateIndex(
            name: "IX_geo_blocks_user_id",
            table: "geo_blocks",
            column: "user_id");
        migrationBuilder.AddForeignKey(
            name: "FK_geo_blocks_users_user_id",
            table: "geo_blocks",
            column: "user_id",
            principalTable: "users",
            principalColumn: "id",
            onDelete: ReferentialAction.Cascade);

        // Restore license/pause columns on users
        migrationBuilder.AddColumn<string>(
            name: "license_level",
            table: "users",
            type: "text",
            nullable: false,
            defaultValue: "Level360");
        migrationBuilder.AddColumn<DateTime>(
            name: "license_expires_at",
            table: "users",
            type: "timestamp with time zone",
            nullable: true);
        migrationBuilder.AddColumn<bool>(
            name: "platform_paused",
            table: "users",
            type: "boolean",
            nullable: false,
            defaultValue: false);
        migrationBuilder.AddColumn<string>(
            name: "ip_mismatch_policy",
            table: "users",
            type: "text",
            nullable: false,
            defaultValue: "Allow");

        // Copy back from customers
        migrationBuilder.Sql(@"
            UPDATE users u
            SET license_level = c.license_level,
                license_expires_at = c.license_expires_at,
                platform_paused = c.platform_paused
            FROM customers c
            WHERE c.id = u.customer_id;
        ");

        // Drop customer_id FK and column from users
        migrationBuilder.DropForeignKey(
            name: "FK_users_customers_customer_id",
            table: "users");
        migrationBuilder.DropIndex(
            name: "IX_users_customer_id",
            table: "users");
        migrationBuilder.DropColumn(name: "customer_id", table: "users");

        // Drop customers table
        migrationBuilder.DropTable(name: "customers");
    }
}
