using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Vezha.Domain.Entities;
using Vezha.Domain.Enums;
using Vezha.Domain.Interfaces;
using Vezha.Domain.Messages;
using MassTransit;

namespace Vezha.AlertEvaluator.Services;

public class AlertEvaluationService
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly IAlertWindowService _windowService;
    private readonly IPublishEndpoint _publishEndpoint;
    private readonly ILogger<AlertEvaluationService> _logger;

    public AlertEvaluationService(
        IServiceScopeFactory scopeFactory,
        IAlertWindowService windowService,
        IPublishEndpoint publishEndpoint,
        ILogger<AlertEvaluationService> logger)
    {
        _scopeFactory = scopeFactory;
        _windowService = windowService;
        _publishEndpoint = publishEndpoint;
        _logger = logger;
    }

    public async Task EvaluateAsync(TelemetryAccepted telemetry, CancellationToken ct)
    {
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<IBusinessDbContext>();

        var rules = await db.AlertRules
            .Where(r => r.ClusterId == telemetry.ClusterId)
            .ToListAsync(ct);

        foreach (var metric in telemetry.Metrics)
        {
            var dimHash = ComputeDimHash(metric.Labels);
            var windowState = await _windowService.GetWindowAsync(
                telemetry.ClusterId, telemetry.ServerId, metric.MetricKey, dimHash, ct);

            var windowSeconds = await _windowService.GetMetricWindowSecondsAsync(
                telemetry.ClusterId, metric.MetricKey, ct);

            // Check for seq gap or session change -> reset
            if (windowState is not null)
            {
                if (windowState.LastSessionId != telemetry.SessionId ||
                    (windowState.LastSeq > 0 && telemetry.Seq != windowState.LastSeq + 1))
                {
                    await _windowService.ResetWindowAsync(
                        telemetry.ClusterId, telemetry.ServerId, metric.MetricKey, dimHash, ct);
                    windowState = null;
                }
            }

            // Update window
            var currentSum = (windowState?.Sum ?? 0) + metric.Value;
            var currentCount = (windowState?.Count ?? 0) + 1;

            // Sliding window: keep only W seconds of data
            if (currentCount > windowSeconds)
            {
                currentSum = currentSum * windowSeconds / currentCount;
                currentCount = windowSeconds;
            }

            var newState = new WindowState(
                Sum: currentSum,
                Count: currentCount,
                WindowSize: windowSeconds,
                LastSessionId: telemetry.SessionId,
                LastSeq: telemetry.Seq
            );

            await _windowService.SetWindowAsync(
                telemetry.ClusterId, telemetry.ServerId, metric.MetricKey, dimHash, newState, ct);

            // Warmup check: count >= min(3, W)
            var warmupThreshold = Math.Min(3, windowSeconds);
            if (currentCount < warmupThreshold) continue;

            var avgValue = currentSum / currentCount;

            // Evaluate matching rules
            var matchingRules = rules.Where(r =>
                r.MetricKey == metric.MetricKey &&
                MatchesDimensionFilter(r.DimensionFilterJson, metric.Labels));

            foreach (var rule in matchingRules)
            {
                await EvaluateRuleAsync(db, rule, telemetry.ServerId, telemetry.ClusterId, avgValue, ct);
            }
        }
    }

    private async Task EvaluateRuleAsync(
        IBusinessDbContext db,
        AlertRule rule,
        Guid serverId,
        Guid clusterId,
        double avgValue,
        CancellationToken ct)
    {
        AlertSeverity? severity = null;

        if (rule.CritEnabled && rule.CritThreshold.HasValue)
        {
            var triggered = rule.Comparator == AlertComparator.Above
                ? avgValue > rule.CritThreshold.Value
                : avgValue < rule.CritThreshold.Value;
            if (triggered) severity = AlertSeverity.Crit;
        }

        if (severity is null && rule.WarnEnabled && rule.WarnThreshold.HasValue)
        {
            var triggered = rule.Comparator == AlertComparator.Above
                ? avgValue > rule.WarnThreshold.Value
                : avgValue < rule.WarnThreshold.Value;
            if (triggered) severity = AlertSeverity.Warn;
        }

        if (severity is null) return;

        // Check cooldown
        var recentIncident = await db.Incidents
            .Where(i => i.ClusterId == clusterId && i.ServerId == serverId &&
                         i.Type == IncidentType.MetricAlert &&
                         i.StartedAt > DateTime.UtcNow.AddSeconds(-rule.CooldownSeconds))
            .AnyAsync(ct);

        if (recentIncident) return;

        var incident = new Incident
        {
            Id = Guid.NewGuid(),
            ClusterId = clusterId,
            ServerId = serverId,
            Type = IncidentType.MetricAlert,
            Severity = severity.Value,
            IsGlobal = false,
            StartedAt = DateTime.UtcNow,
            MetadataJson = JsonSerializer.Serialize(new
            {
                rule_id = rule.Id,
                metric_key = rule.MetricKey,
                avg_value = avgValue,
                threshold = severity == AlertSeverity.Crit ? rule.CritThreshold : rule.WarnThreshold
            })
        };

        db.Incidents.Add(incident);
        await db.SaveChangesAsync(ct);

        await _publishEndpoint.Publish(new IncidentStarted(
            incident.Id, clusterId, serverId, incident.Type.ToString(),
            severity.Value.ToString(), false, incident.MetadataJson, DateTime.UtcNow), ct);

        // Send notification requests
        var channels = await db.NotificationChannels
            .Where(c => c.UserId == rule.UserId && c.Verified)
            .ToListAsync(ct);

        foreach (var channel in channels)
        {
            await _publishEndpoint.Publish(new NotificationRequest(
                Guid.NewGuid(), rule.UserId, channel.Type.ToString(),
                $"Alert: {rule.MetricKey} {rule.Comparator} threshold",
                $"Server {serverId}: {rule.MetricKey} avg={avgValue:F2}, threshold={(severity == AlertSeverity.Crit ? rule.CritThreshold : rule.WarnThreshold):F2}",
                channel.ConfigJson, DateTime.UtcNow), ct);
        }
    }

    private static string ComputeDimHash(Dictionary<string, string> labels)
    {
        if (labels.Count == 0) return "default";
        var sorted = string.Join(",", labels.OrderBy(kv => kv.Key).Select(kv => $"{kv.Key}={kv.Value}"));
        var bytes = Encoding.UTF8.GetBytes(sorted);
        var hash = SHA256.HashData(bytes);
        return Convert.ToHexString(hash)[..16].ToLowerInvariant();
    }

    private static bool MatchesDimensionFilter(string? filterJson, Dictionary<string, string> labels)
    {
        if (string.IsNullOrEmpty(filterJson)) return true;
        var filter = JsonSerializer.Deserialize<Dictionary<string, string>>(filterJson);
        if (filter is null) return true;
        return filter.All(kv => labels.TryGetValue(kv.Key, out var val) && val == kv.Value);
    }
}
