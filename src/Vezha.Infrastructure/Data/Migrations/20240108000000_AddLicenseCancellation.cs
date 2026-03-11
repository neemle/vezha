using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Vezha.Infrastructure.Data.Migrations;

/// <inheritdoc />
public partial class AddLicenseCancellation : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<DateTime>(
            name: "cancelled_at",
            table: "licenses",
            type: "timestamp with time zone",
            nullable: true);

        migrationBuilder.AddColumn<string>(
            name: "cancel_reason",
            table: "licenses",
            type: "text",
            nullable: true);

        migrationBuilder.AddColumn<string>(
            name: "cancel_comment",
            table: "licenses",
            type: "character varying(500)",
            maxLength: 500,
            nullable: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(
            name: "cancelled_at",
            table: "licenses");

        migrationBuilder.DropColumn(
            name: "cancel_reason",
            table: "licenses");

        migrationBuilder.DropColumn(
            name: "cancel_comment",
            table: "licenses");
    }
}
