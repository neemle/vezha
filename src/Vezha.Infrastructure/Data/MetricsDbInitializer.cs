using Microsoft.Extensions.Configuration;
using Npgsql;

namespace Vezha.Infrastructure.Data;

public class MetricsDbInitializer
{
    private readonly string _connectionString;
    private readonly int _retentionDays;
    private readonly int _chunkIntervalDays;

    public MetricsDbInitializer(IConfiguration configuration)
    {
        _connectionString = configuration.GetConnectionString("MetricsDb")
            ?? throw new InvalidOperationException("MetricsDb connection string not configured");
        _retentionDays = configuration.GetValue("TIMESCALE_RETENTION_DAYS", 30);
        _chunkIntervalDays = configuration.GetValue("TIMESCALE_CHUNK_INTERVAL_DAYS", 1);
    }

    public async Task InitializeAsync(CancellationToken ct = default)
    {
        await using var conn = new NpgsqlConnection(_connectionString);
        await conn.OpenAsync(ct);

        await ExecuteNonQueryAsync(conn, "CREATE EXTENSION IF NOT EXISTS timescaledb CASCADE;", ct);

        await ExecuteNonQueryAsync(conn, @"
            CREATE TABLE IF NOT EXISTS host_metrics (
                time        TIMESTAMPTZ      NOT NULL,
                server_id   UUID             NOT NULL,
                metric_key  TEXT             NOT NULL,
                labels      JSONB,
                value       DOUBLE PRECISION NOT NULL
            );", ct);

        await ExecuteNonQueryAsync(conn, @"
            SELECT create_hypertable('host_metrics', 'time',
                chunk_time_interval => INTERVAL '" + _chunkIntervalDays + @" day',
                if_not_exists => TRUE
            );", ct);

        await ExecuteNonQueryAsync(conn, @"
            CREATE TABLE IF NOT EXISTS process_metrics (
                time        TIMESTAMPTZ      NOT NULL,
                server_id   UUID             NOT NULL,
                group_kind  TEXT             NOT NULL,
                group_id    TEXT             NOT NULL,
                labels      JSONB,
                metric_key  TEXT             NOT NULL,
                value       DOUBLE PRECISION NOT NULL
            );", ct);

        await ExecuteNonQueryAsync(conn, @"
            SELECT create_hypertable('process_metrics', 'time',
                chunk_time_interval => INTERVAL '" + _chunkIntervalDays + @" day',
                if_not_exists => TRUE
            );", ct);

        await ExecuteNonQueryAsync(conn,
            $"SELECT add_retention_policy('host_metrics', INTERVAL '{_retentionDays} days', if_not_exists => TRUE);", ct);
        await ExecuteNonQueryAsync(conn,
            $"SELECT add_retention_policy('process_metrics', INTERVAL '{_retentionDays} days', if_not_exists => TRUE);", ct);

        // Enable compression before adding compression policies
        await ExecuteNonQueryAsync(conn, @"
            ALTER TABLE host_metrics SET (
                timescaledb.compress,
                timescaledb.compress_segmentby = 'server_id,metric_key'
            );", ct);

        await ExecuteNonQueryAsync(conn, @"
            ALTER TABLE process_metrics SET (
                timescaledb.compress,
                timescaledb.compress_segmentby = 'server_id,group_kind,group_id,metric_key'
            );", ct);

        await ExecuteNonQueryAsync(conn,
            "SELECT add_compression_policy('host_metrics', INTERVAL '2 days', if_not_exists => TRUE);", ct);
        await ExecuteNonQueryAsync(conn,
            "SELECT add_compression_policy('process_metrics', INTERVAL '2 days', if_not_exists => TRUE);", ct);
    }

    private static async Task ExecuteNonQueryAsync(NpgsqlConnection conn, string sql, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand(sql, conn);
        await cmd.ExecuteNonQueryAsync(ct);
    }
}
