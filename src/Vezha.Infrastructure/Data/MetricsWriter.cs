using System.Diagnostics;
using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Npgsql;
using NpgsqlTypes;
using Vezha.Domain.Interfaces;

namespace Vezha.Infrastructure.Data;

public class MetricsWriter : IMetricsWriter
{
    private static readonly Prometheus.Histogram WriteDuration = Prometheus.Metrics
        .CreateHistogram("vezha_timescale_write_duration_seconds", "TimescaleDB write duration in seconds");
    private static readonly Prometheus.Counter WriteErrors = Prometheus.Metrics
        .CreateCounter("vezha_timescale_write_errors_total", "Total TimescaleDB write errors");

    private readonly string _connectionString;

    public MetricsWriter(IConfiguration configuration)
    {
        _connectionString = configuration.GetConnectionString("MetricsDb")
            ?? throw new InvalidOperationException("MetricsDb connection string not configured");
    }

    public async Task WriteHostMetricsAsync(IReadOnlyList<HostMetricRow> rows, CancellationToken ct = default)
    {
        if (rows.Count == 0) return;

        var sw = Stopwatch.StartNew();
        try
        {
            await using var conn = new NpgsqlConnection(_connectionString);
            await conn.OpenAsync(ct);

            await using var writer = await conn.BeginBinaryImportAsync(
                "COPY host_metrics (time, server_id, metric_key, labels, value) FROM STDIN (FORMAT BINARY)", ct);

            foreach (var row in rows)
            {
                await writer.StartRowAsync(ct);
                await writer.WriteAsync(row.Time, NpgsqlDbType.TimestampTz, ct);
                await writer.WriteAsync(row.ServerId, NpgsqlDbType.Uuid, ct);
                await writer.WriteAsync(row.MetricKey, NpgsqlDbType.Text, ct);
                if (row.LabelsJson is not null)
                    await writer.WriteAsync(row.LabelsJson, NpgsqlDbType.Jsonb, ct);
                else
                    await writer.WriteNullAsync(ct);
                await writer.WriteAsync(row.Value, NpgsqlDbType.Double, ct);
            }

            await writer.CompleteAsync(ct);
        }
        catch
        {
            WriteErrors.Inc();
            throw;
        }
        finally
        {
            sw.Stop();
            WriteDuration.Observe(sw.Elapsed.TotalSeconds);
        }
    }

    public async Task WriteProcessMetricsAsync(IReadOnlyList<ProcessMetricRow> rows, CancellationToken ct = default)
    {
        if (rows.Count == 0) return;

        var sw = Stopwatch.StartNew();
        try
        {
            await using var conn = new NpgsqlConnection(_connectionString);
            await conn.OpenAsync(ct);

            await using var writer = await conn.BeginBinaryImportAsync(
                "COPY process_metrics (time, server_id, group_kind, group_id, labels, metric_key, value) FROM STDIN (FORMAT BINARY)", ct);

            foreach (var row in rows)
            {
                await writer.StartRowAsync(ct);
                await writer.WriteAsync(row.Time, NpgsqlDbType.TimestampTz, ct);
                await writer.WriteAsync(row.ServerId, NpgsqlDbType.Uuid, ct);
                await writer.WriteAsync(row.GroupKind, NpgsqlDbType.Text, ct);
                await writer.WriteAsync(row.GroupId, NpgsqlDbType.Text, ct);
                if (row.LabelsJson is not null)
                    await writer.WriteAsync(row.LabelsJson, NpgsqlDbType.Jsonb, ct);
                else
                    await writer.WriteNullAsync(ct);
                await writer.WriteAsync(row.MetricKey, NpgsqlDbType.Text, ct);
                await writer.WriteAsync(row.Value, NpgsqlDbType.Double, ct);
            }

            await writer.CompleteAsync(ct);
        }
        catch
        {
            WriteErrors.Inc();
            throw;
        }
        finally
        {
            sw.Stop();
            WriteDuration.Observe(sw.Elapsed.TotalSeconds);
        }
    }
}
