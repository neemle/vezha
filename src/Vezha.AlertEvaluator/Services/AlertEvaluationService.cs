using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Vezha.Domain.Entities;
using Vezha.Domain.Enums;
using Vezha.Domain.Interfaces;
using Vezha.Domain.Messages;

namespace Vezha.AlertEvaluator.Services;

public class AlertEvaluationService
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly IAlertWindowService _windowService;
    private readonly IEventBus _eventBus;
    private readonly IAuditService _audit;
    private readonly ILogger<AlertEvaluationService> _logger;

    public AlertEvaluationService(
        IServiceScopeFactory scopeFactory,
        IAlertWindowService windowService,
        IEventBus eventBus,
        IAuditService audit,
        ILogger<AlertEvaluationService> logger)
    {
        _scopeFactory = scopeFactory;
        _windowService = windowService;
        _eventBus = eventBus;
        _audit = audit;
        _logger = logger;
    }

    public async Task EvaluateAsync(TelemetryAccepted telemetry, CancellationToken ct)
    {
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<IBusinessDbContext>();

        var rules = await db.AlertRules
            .Where(r => r.ClusterId == telemetry.ClusterId)
            .ToListAsync(ct);

        // Build combined metric list: host metrics + process group metrics
        var allMetrics = new List<MetricPointMessage>(telemetry.Metrics);
        foreach (var pg in telemetry.ProcessGroups)
        {
            foreach (var m in pg.Metrics)
            {
                var labels = new Dictionary<string, string>(m.Labels);
                foreach (var kv in pg.Labels)
                    labels.TryAdd(kv.Key, kv.Value);
                allMetrics.Add(new MetricPointMessage(m.MetricKey, labels, m.Value));
            }
        }

        // Phase 1: Update windows and collect per-rule trigger results
        var triggers = new Dictionary<Guid, RuleTrigger>();

        foreach (var metric in allMetrics)
        {
            var avg = await UpdateWindowAndGetAvgAsync(telemetry, metric, ct);
            if (avg is null) continue;

            var matchingRules = rules.Where(r =>
                r.MetricKey == metric.MetricKey &&
                MatchesDimensionFilter(r.DimensionFilterJson, metric.Labels));

            foreach (var rule in matchingRules)
            {
                var severity = EvaluateThreshold(rule, avg.Value);
                if (severity is not null)
                    triggers[rule.Id] = new RuleTrigger(rule, severity.Value, avg.Value);
            }
        }

        // Phase 2: Fire incidents for standalone rules
        foreach (var trigger in triggers.Values.Where(t => t.Rule.GroupId is null))
        {
            await FireIncidentAsync(
                db, trigger.Rule, telemetry.ServerId, telemetry.ClusterId,
                trigger.Severity, trigger.AvgValue, trigger.Rule.CooldownSeconds,
                trigger.Rule.ChannelsJson, trigger.Rule.UserId, ct);
        }

        // Phase 3: AND-group logic — fire only when ALL rules in group triggered
        await EvaluateGroupsAsync(db, rules, triggers, telemetry, ct);
    }

    private async Task EvaluateGroupsAsync(
        IBusinessDbContext db,
        List<AlertRule> allRules,
        Dictionary<Guid, RuleTrigger> triggers,
        TelemetryAccepted telemetry,
        CancellationToken ct)
    {
        var groupedRules = allRules
            .Where(r => r.GroupId.HasValue)
            .GroupBy(r => r.GroupId!.Value);

        foreach (var grp in groupedRules)
        {
            var groupId = grp.Key;
            var rulesInGroup = grp.ToList();

            // ALL rules in the group must have triggered
            var allTriggered = rulesInGroup.All(r => triggers.ContainsKey(r.Id));
            if (!allTriggered) continue;

            // Use the worst severity across the group
            var worstSeverity = rulesInGroup
                .Select(r => triggers[r.Id].Severity)
                .Max();

            // Load group entity for cooldown + channels
            var group = await db.AlertRuleGroups
                .FirstOrDefaultAsync(g => g.Id == groupId, ct);
            if (group is null) continue;

            var metadata = JsonSerializer.Serialize(new
            {
                group_id = groupId,
                group_name = group.Name,
                triggered_rules = rulesInGroup.Select(r => new
                {
                    rule_id = r.Id,
                    metric_key = r.MetricKey,
                    avg_value = triggers[r.Id].AvgValue,
                    threshold = triggers[r.Id].Severity == AlertSeverity.Crit
                        ? r.CritThreshold : r.WarnThreshold
                })
            });

            await FireGroupIncidentAsync(
                db, group, rulesInGroup, telemetry.ServerId, telemetry.ClusterId,
                worstSeverity, metadata, ct);
        }
    }

    private async Task<double?> UpdateWindowAndGetAvgAsync(
        TelemetryAccepted telemetry,
        MetricPointMessage metric,
        CancellationToken ct)
    {
        var dimHash = ComputeDimHash(metric.Labels);
        var windowState = await _windowService.GetWindowAsync(
            telemetry.ClusterId, telemetry.ServerId, metric.MetricKey, dimHash, ct);

        var windowSeconds = await _windowService.GetMetricWindowSecondsAsync(
            telemetry.ClusterId, metric.MetricKey, ct);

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

        var ring = windowState?.Ring ?? new double[windowSeconds];
        var idx = windowState?.Idx ?? 0;
        var count = windowState?.Count ?? 0;
        var sum = windowState?.Sum ?? 0;

        if (ring.Length != windowSeconds)
        {
            ring = new double[windowSeconds];
            idx = 0;
            count = 0;
            sum = 0;
        }

        if (count >= windowSeconds)
            sum -= ring[idx];
        else
            count++;

        ring[idx] = metric.Value;
        sum += metric.Value;
        idx = (idx + 1) % windowSeconds;

        var newState = new WindowState(
            Sum: sum, Count: count, WindowSize: windowSeconds,
            Idx: idx, LastSessionId: telemetry.SessionId,
            LastSeq: telemetry.Seq, Ring: ring);

        await _windowService.SetWindowAsync(
            telemetry.ClusterId, telemetry.ServerId, metric.MetricKey, dimHash, newState, ct);

        var warmupThreshold = Math.Min(3, windowSeconds);
        if (count < warmupThreshold) return null;

        return sum / count;
    }

    private static AlertSeverity? EvaluateThreshold(AlertRule rule, double avgValue)
    {
        if (rule.CritEnabled && rule.CritThreshold.HasValue)
        {
            var triggered = rule.Comparator == AlertComparator.Above
                ? avgValue > rule.CritThreshold.Value
                : avgValue < rule.CritThreshold.Value;
            if (triggered) return AlertSeverity.Crit;
        }

        if (rule.WarnEnabled && rule.WarnThreshold.HasValue)
        {
            var triggered = rule.Comparator == AlertComparator.Above
                ? avgValue > rule.WarnThreshold.Value
                : avgValue < rule.WarnThreshold.Value;
            if (triggered) return AlertSeverity.Warn;
        }

        return null;
    }

    private async Task FireIncidentAsync(
        IBusinessDbContext db, AlertRule rule,
        Guid serverId, Guid clusterId,
        AlertSeverity severity, double avgValue,
        int cooldownSeconds, string? channelsJson,
        Guid userId, CancellationToken ct)
    {
        var recentIncident = await db.Incidents
            .Where(i => i.ClusterId == clusterId && i.ServerId == serverId &&
                         i.Type == IncidentType.MetricAlert &&
                         i.StartedAt > DateTime.UtcNow.AddSeconds(-cooldownSeconds))
            .AnyAsync(ct);
        if (recentIncident) return;

        var incident = new Incident
        {
            Id = Guid.NewGuid(),
            ClusterId = clusterId,
            ServerId = serverId,
            Type = IncidentType.MetricAlert,
            Severity = severity,
            IsGlobal = false,
            StartedAt = DateTime.UtcNow,
            MetadataJson = JsonSerializer.Serialize(new
            {
                rule_id = rule.Id,
                metric_key = rule.MetricKey,
                avg_value = avgValue,
                threshold = severity == AlertSeverity.Crit
                    ? rule.CritThreshold : rule.WarnThreshold
            })
        };

        db.Incidents.Add(incident);

        var thresholdLabel = severity == AlertSeverity.Crit ? "critical" : "warning";
        var thresholdValue = severity == AlertSeverity.Crit
            ? rule.CritThreshold : rule.WarnThreshold;

        db.IncidentEvents.Add(new IncidentEvent
        {
            Id = Guid.NewGuid(),
            IncidentId = incident.Id,
            EventType = "AlertTriggered",
            Message = $"Metric {rule.MetricKey} {thresholdLabel} threshold "
                + $"breached: value {avgValue}, threshold {thresholdValue}",
            CreatedAt = DateTime.UtcNow
        });

        await db.SaveChangesAsync(ct);

        await _audit.AppendAsync(
            clusterId, ActorType.System, "AlertEvaluator",
            AuditAction.IncidentStart, "Incident", incident.Id.ToString(),
            metadataJson: incident.MetadataJson, ct: ct);

        await _eventBus.PublishAsync(new IncidentStarted(
            incident.Id, clusterId, serverId, incident.Type.ToString(),
            severity.ToString(), false, incident.MetadataJson, DateTime.UtcNow), ct);

        await SendNotificationsAsync(
            db, userId, rule.MetricKey, rule.Comparator,
            serverId, avgValue, severity, ct);
    }

    private async Task FireGroupIncidentAsync(
        IBusinessDbContext db, AlertRuleGroup group,
        List<AlertRule> rulesInGroup,
        Guid serverId, Guid clusterId,
        AlertSeverity severity, string metadataJson,
        CancellationToken ct)
    {
        var recentIncident = await db.Incidents
            .Where(i => i.ClusterId == clusterId && i.ServerId == serverId &&
                         i.Type == IncidentType.MetricAlert &&
                         i.StartedAt > DateTime.UtcNow.AddSeconds(-group.CooldownSeconds))
            .AnyAsync(ct);
        if (recentIncident) return;

        var incident = new Incident
        {
            Id = Guid.NewGuid(),
            ClusterId = clusterId,
            ServerId = serverId,
            Type = IncidentType.MetricAlert,
            Severity = severity,
            IsGlobal = false,
            StartedAt = DateTime.UtcNow,
            MetadataJson = metadataJson
        };

        db.Incidents.Add(incident);

        var ruleNames = string.Join(" AND ",
            rulesInGroup.Select(r => r.MetricKey));

        db.IncidentEvents.Add(new IncidentEvent
        {
            Id = Guid.NewGuid(),
            IncidentId = incident.Id,
            EventType = "GroupAlertTriggered",
            Message = $"Alert group '{group.Name}' triggered: all conditions met ({ruleNames})",
            CreatedAt = DateTime.UtcNow
        });

        await db.SaveChangesAsync(ct);

        await _audit.AppendAsync(
            clusterId, ActorType.System, "AlertEvaluator",
            AuditAction.IncidentStart, "Incident", incident.Id.ToString(),
            metadataJson: metadataJson, ct: ct);

        await _eventBus.PublishAsync(new IncidentStarted(
            incident.Id, clusterId, serverId, incident.Type.ToString(),
            severity.ToString(), false, metadataJson, DateTime.UtcNow), ct);

        // Send notifications using group owner's channels
        var channels = await db.NotificationChannels
            .Where(c => c.UserId == group.UserId && c.Verified)
            .ToListAsync(ct);

        var server = await db.Servers.FindAsync(new object[] { serverId }, ct);
        var serverLabel = server?.Alias ?? server?.Name ?? serverId.ToString();

        foreach (var channel in channels)
        {
            await _eventBus.PublishAsync(new NotificationRequest(
                Guid.NewGuid(), group.UserId, channel.Type.ToString(),
                $"Alert Group: {group.Name}",
                $"Server {serverLabel}: all conditions in '{group.Name}' met",
                channel.ConfigJson, DateTime.UtcNow), ct);
        }
    }

    private async Task SendNotificationsAsync(
        IBusinessDbContext db, Guid userId,
        string metricKey, AlertComparator comparator,
        Guid serverId, double avgValue,
        AlertSeverity severity, CancellationToken ct)
    {
        var server = await db.Servers.FindAsync(new object[] { serverId }, ct);
        var serverLabel = server?.Alias ?? server?.Name ?? serverId.ToString();

        var channels = await db.NotificationChannels
            .Where(c => c.UserId == userId && c.Verified)
            .ToListAsync(ct);

        foreach (var channel in channels)
        {
            await _eventBus.PublishAsync(new NotificationRequest(
                Guid.NewGuid(), userId, channel.Type.ToString(),
                $"Alert: {metricKey} {comparator} threshold",
                $"Server {serverLabel}: {metricKey} avg={avgValue:F2}",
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

    private record RuleTrigger(AlertRule Rule, AlertSeverity Severity, double AvgValue);
}
