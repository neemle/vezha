using System.Collections.Concurrent;
using StackExchange.Redis;
using Vezha.Domain.Messages;
using Vezha.AlertEvaluator.Services;
using Vezha.Domain.Interfaces;

namespace Vezha.AlertEvaluator.Consumers;

public class TelemetryAcceptedConsumer : IMessageHandler<TelemetryAccepted>
{
    private static readonly Prometheus.Counter TelemetryProcessedTotal = Prometheus.Metrics
        .CreateCounter("vezha_telemetry_processed_total", "Total telemetry messages processed by alert evaluator");
    private static readonly Prometheus.Counter TelemetryDedupSkippedTotal = Prometheus.Metrics
        .CreateCounter("vezha_telemetry_dedup_skipped_total", "Total telemetry messages skipped by dedup");
    private static readonly Prometheus.Counter IncidentsCreatedTotal = Prometheus.Metrics
        .CreateCounter("vezha_incidents_created_total", "Total incidents created by alert evaluator");

    private static readonly TimeSpan DbMetricCacheTtl = TimeSpan.FromMinutes(5);

    private readonly AlertEvaluationService _evaluationService;
    private readonly IMetricsWriter _metricsWriter;
    private readonly IMetricsReader _metricsReader;
    private readonly IConnectionMultiplexer _redis;
    private readonly ILogger<TelemetryAcceptedConsumer> _logger;

    private readonly ConcurrentDictionary<Guid, (DateTime FetchedAt, List<MetricPointMessage> Metrics)> _dbMetricCache = new();

    public TelemetryAcceptedConsumer(
        AlertEvaluationService evaluationService,
        IMetricsWriter metricsWriter,
        IMetricsReader metricsReader,
        IConnectionMultiplexer redis,
        ILogger<TelemetryAcceptedConsumer> logger)
    {
        _evaluationService = evaluationService;
        _metricsWriter = metricsWriter;
        _metricsReader = metricsReader;
        _redis = redis;
        _logger = logger;
    }

    public async Task HandleAsync(TelemetryAccepted message, DateTime sentTime, CancellationToken ct)
    {
        var msg = message;

        if (await IsDuplicateAsync(msg))
        {
            TelemetryDedupSkippedTotal.Inc();
            return;
        }

        TelemetryProcessedTotal.Inc();

        await WriteHostMetricsAsync(msg, ct);
        await WriteProcessMetricsAsync(msg, ct);

        // Enrich with DB-sourced metrics (e.g. license.days_until_expiry) for alert evaluation
        var enriched = await EnrichWithDbMetricsAsync(msg, ct);
        await _evaluationService.EvaluateAsync(enriched, ct);
        await UpdateDedupStateAsync(msg);
    }

    private async Task<bool> IsDuplicateAsync(TelemetryAccepted msg)
    {
        var db = _redis.GetDatabase();
        var key = $"dedup:{msg.ServerId}";

        var values = await db.HashGetAsync(key, new RedisValue[]
        {
            "session_id",
            "last_seq"
        });

        var storedSession = values[0].HasValue ? values[0].ToString() : null;
        var storedSeq = values[1].HasValue ? (ulong?)ulong.Parse(values[1]!) : null;

        // Different session resets dedup — not a duplicate
        if (storedSession != msg.SessionId)
            return false;

        // Same session: duplicate if seq <= last_seq
        return storedSeq.HasValue && msg.Seq <= storedSeq.Value;
    }

    private async Task UpdateDedupStateAsync(TelemetryAccepted msg)
    {
        var db = _redis.GetDatabase();
        var key = $"dedup:{msg.ServerId}";

        await db.HashSetAsync(key, new HashEntry[]
        {
            new("session_id", msg.SessionId),
            new("last_seq", msg.Seq.ToString())
        });

        await db.KeyExpireAsync(key, TimeSpan.FromMinutes(10));
    }

    private async Task WriteHostMetricsAsync(
        TelemetryAccepted msg,
        CancellationToken ct)
    {
        var hostRows = msg.Metrics.Select(m => new HostMetricRow(
            msg.Timestamp, msg.ServerId, m.MetricKey,
            m.Labels.Count > 0
                ? System.Text.Json.JsonSerializer.Serialize(m.Labels)
                : null,
            m.Value)).ToList();

        hostRows.AddRange(ComputeDerivedMetrics(msg));

        await _metricsWriter.WriteHostMetricsAsync(hostRows, ct);
    }

    private static List<HostMetricRow> ComputeDerivedMetrics(
        TelemetryAccepted msg)
    {
        var derived = new List<HostMetricRow>();
        var metrics = msg.Metrics;

        // Memory: free MiB and free %
        var ramTotal = metrics.FirstOrDefault(
            m => m.MetricKey == "mem.ram_total_mib");
        var ramUsed = metrics.FirstOrDefault(
            m => m.MetricKey == "mem.ram_used_mib");

        if (ramTotal is not null && ramUsed is not null
            && ramTotal.Value > 0)
        {
            var freeMib = ramTotal.Value - ramUsed.Value;
            var freePct = freeMib / ramTotal.Value * 100.0;

            derived.Add(new HostMetricRow(
                msg.Timestamp, msg.ServerId,
                "mem.free_mib", null, freeMib));
            derived.Add(new HostMetricRow(
                msg.Timestamp, msg.ServerId,
                "mem.free_pct", null, Math.Round(freePct, 2)));
        }

        // Filesystem: free % per mount
        var fsMounts = metrics
            .Where(m => m.MetricKey is "fs.total_mib" or "fs.free_mib")
            .GroupBy(m => m.Labels.GetValueOrDefault("mount", ""));

        foreach (var mount in fsMounts)
        {
            var total = mount.FirstOrDefault(
                m => m.MetricKey == "fs.total_mib");
            var free = mount.FirstOrDefault(
                m => m.MetricKey == "fs.free_mib");

            if (total is null || free is null || total.Value <= 0)
                continue;

            var freePct = free.Value / total.Value * 100.0;
            var labelsJson = total.Labels.Count > 0
                ? System.Text.Json.JsonSerializer.Serialize(total.Labels)
                : null;

            derived.Add(new HostMetricRow(
                msg.Timestamp, msg.ServerId,
                "fs.free_pct", labelsJson, Math.Round(freePct, 2)));
        }

        return derived;
    }

    private async Task WriteProcessMetricsAsync(
        TelemetryAccepted msg,
        CancellationToken ct)
    {
        var processRows = msg.ProcessGroups
            .SelectMany(pg => pg.Metrics.Select(m => new ProcessMetricRow(
                msg.Timestamp, msg.ServerId, pg.GroupKind, pg.GroupId,
                pg.Labels.Count > 0
                    ? System.Text.Json.JsonSerializer.Serialize(pg.Labels)
                    : null,
                m.MetricKey, m.Value)))
            .ToList();

        if (processRows.Count > 0)
            await _metricsWriter.WriteProcessMetricsAsync(processRows, ct);
    }

    private async Task<TelemetryAccepted> EnrichWithDbMetricsAsync(
        TelemetryAccepted msg, CancellationToken ct)
    {
        var dbMetrics = await GetCachedDbMetricsAsync(msg.ServerId, ct);
        if (dbMetrics.Count == 0) return msg;

        var enrichedMetrics = new List<MetricPointMessage>(msg.Metrics);
        enrichedMetrics.AddRange(dbMetrics);

        return msg with { Metrics = enrichedMetrics };
    }

    private async Task<List<MetricPointMessage>> GetCachedDbMetricsAsync(
        Guid serverId, CancellationToken ct)
    {
        if (_dbMetricCache.TryGetValue(serverId, out var cached) &&
            DateTime.UtcNow - cached.FetchedAt < DbMetricCacheTtl)
        {
            return cached.Metrics;
        }

        try
        {
            var since = DateTime.UtcNow.AddDays(-1);
            var hostMetrics = await _metricsReader.GetLatestHostMetricsAsync(
                new[] { serverId }, since, ct);

            var dbMetrics = new List<MetricPointMessage>();
            foreach (var m in hostMetrics)
            {
                if (m.MetricKey == "license.days_until_expiry")
                {
                    dbMetrics.Add(new MetricPointMessage(
                        m.MetricKey, new Dictionary<string, string>(), m.Value));
                }
            }

            _dbMetricCache[serverId] = (DateTime.UtcNow, dbMetrics);
            return dbMetrics;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex,
                "Failed to fetch DB metrics for server {ServerId}", serverId);
            return new List<MetricPointMessage>();
        }
    }
}
