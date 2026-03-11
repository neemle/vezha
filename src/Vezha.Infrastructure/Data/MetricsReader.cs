using Microsoft.Extensions.Configuration;
using Npgsql;
using Vezha.Domain.Interfaces;

namespace Vezha.Infrastructure.Data;

public class MetricsReader : IMetricsReader
{
    private readonly string _connectionString;

    public MetricsReader(IConfiguration configuration)
    {
        _connectionString = configuration.GetConnectionString("MetricsDb")
            ?? throw new InvalidOperationException("MetricsDb connection string not configured");
    }

    public async Task<IReadOnlyList<LatestHostMetric>> GetLatestHostMetricsAsync(IEnumerable<Guid> serverIds, DateTime since, CancellationToken ct = default)
    {
        var ids = serverIds.ToArray();
        if (ids.Length == 0) return Array.Empty<LatestHostMetric>();

        await using var conn = new NpgsqlConnection(_connectionString);
        await conn.OpenAsync(ct);

        // Get latest metric per server+metric_key using DISTINCT ON
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = @"
            SELECT DISTINCT ON (server_id, metric_key)
                server_id, metric_key, value, time
            FROM host_metrics
            WHERE server_id = ANY(@ids) AND time >= @since
            ORDER BY server_id, metric_key, time DESC";
        cmd.Parameters.AddWithValue("ids", ids);
        cmd.Parameters.AddWithValue("since", since);

        var results = new List<LatestHostMetric>();
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            results.Add(new LatestHostMetric(
                reader.GetGuid(0),
                reader.GetString(1),
                reader.GetDouble(2),
                reader.GetDateTime(3)));
        }
        return results;
    }

    public async Task<IReadOnlyList<LatestProcessMetric>> GetLatestProcessMetricsAsync(IEnumerable<Guid> serverIds, DateTime since, CancellationToken ct = default)
    {
        var ids = serverIds.ToArray();
        if (ids.Length == 0) return Array.Empty<LatestProcessMetric>();

        await using var conn = new NpgsqlConnection(_connectionString);
        await conn.OpenAsync(ct);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = @"
            SELECT DISTINCT ON (server_id, group_kind, group_id, metric_key)
                server_id, group_kind, group_id, metric_key, value, time
            FROM process_metrics
            WHERE server_id = ANY(@ids) AND time >= @since
            ORDER BY server_id, group_kind, group_id, metric_key, time DESC";
        cmd.Parameters.AddWithValue("ids", ids);
        cmd.Parameters.AddWithValue("since", since);

        var results = new List<LatestProcessMetric>();
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            results.Add(new LatestProcessMetric(
                reader.GetGuid(0),
                reader.GetString(1),
                reader.GetString(2),
                reader.GetString(3),
                reader.GetDouble(4),
                reader.GetDateTime(5)));
        }
        return results;
    }

    public async Task<IReadOnlyList<HistoricalHostMetric>> GetHistoricalHostMetricsAsync(
        Guid serverId, DateTime from, DateTime to, TimeSpan interval, CancellationToken ct = default)
    {
        if (serverId == Guid.Empty) return Array.Empty<HistoricalHostMetric>();

        await using var conn = new NpgsqlConnection(_connectionString);
        await conn.OpenAsync(ct);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = @"
            SELECT time_bucket(@interval, time) AS bucket,
                   metric_key, AVG(value) AS value
            FROM host_metrics
            WHERE server_id = @serverId AND time >= @from AND time < @to
            GROUP BY bucket, metric_key
            ORDER BY bucket, metric_key";
        cmd.Parameters.AddWithValue("interval", interval);
        cmd.Parameters.AddWithValue("serverId", serverId);
        cmd.Parameters.AddWithValue("from", from);
        cmd.Parameters.AddWithValue("to", to);

        var results = new List<HistoricalHostMetric>();
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            results.Add(new HistoricalHostMetric(
                reader.GetDateTime(0),
                reader.GetString(1),
                reader.GetDouble(2)));
        }
        return results;
    }

    public async Task<IReadOnlyList<HistoricalProcessMetric>> GetHistoricalProcessMetricsAsync(
        Guid serverId, DateTime from, DateTime to, TimeSpan interval, CancellationToken ct = default)
    {
        if (serverId == Guid.Empty) return Array.Empty<HistoricalProcessMetric>();

        await using var conn = new NpgsqlConnection(_connectionString);
        await conn.OpenAsync(ct);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = @"
            SELECT time_bucket(@interval, time) AS bucket,
                   group_kind, group_id, metric_key, AVG(value) AS value
            FROM process_metrics
            WHERE server_id = @serverId AND time >= @from AND time < @to
            GROUP BY bucket, group_kind, group_id, metric_key
            ORDER BY bucket, group_kind, group_id, metric_key";
        cmd.Parameters.AddWithValue("interval", interval);
        cmd.Parameters.AddWithValue("serverId", serverId);
        cmd.Parameters.AddWithValue("from", from);
        cmd.Parameters.AddWithValue("to", to);

        var results = new List<HistoricalProcessMetric>();
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            results.Add(new HistoricalProcessMetric(
                reader.GetDateTime(0),
                reader.GetString(1),
                reader.GetString(2),
                reader.GetString(3),
                reader.GetDouble(4)));
        }
        return results;
    }
}
