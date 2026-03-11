using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Vezha.Infrastructure.Data.Migrations;

/// <inheritdoc />
public partial class AddServerAlias : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.Sql("""
            ALTER TABLE servers ADD COLUMN IF NOT EXISTS alias character varying(255) NULL;
            """);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(
            name: "alias",
            table: "servers");
    }
}
