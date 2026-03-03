using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Vezha.Domain.Entities;
using Vezha.Domain.Enums;
using Vezha.Domain.Interfaces;
using Vezha.Domain.Messages;

namespace Vezha.AlertEvaluator.Services;

public class OfflineDetectionService : BackgroundService
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ISessionLeaseService _sessionLease;
    private readonly IEventBus _eventBus;
    private readonly IAuditService _audit;
    private readonly ILogger<OfflineDetectionService> _logger;

    public OfflineDetectionService(
        IServiceScopeFactory scopeFactory,
        ISessionLeaseService sessionLease,
        IEventBus eventBus,
        IAuditService audit,
        ILogger<OfflineDetectionService> logger)
    {
        _scopeFactory = scopeFactory;
        _sessionLease = sessionLease;
        _eventBus = eventBus;
        _audit = audit;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(15));
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            try
            {
                await CheckOfflineServersAsync(stoppingToken);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error in offline detection");
            }
        }
    }

    private async Task ResolveOfflineIncidentAsync(
        IBusinessDbContext db, Cluster cluster, Server server, CancellationToken ct)
    {
        var openIncident = await db.Incidents
            .FirstOrDefaultAsync(i =>
                i.ServerId == server.Id &&
                i.Type == IncidentType.ServerOffline &&
                i.EndedAt == null, ct);

        if (openIncident is null) return;

        openIncident.EndedAt = DateTime.UtcNow;

        db.IncidentEvents.Add(new IncidentEvent
        {
            Id = Guid.NewGuid(),
            IncidentId = openIncident.Id,
            EventType = "ServerBackOnline",
            Message = $"Server {server.Alias ?? server.Name} ({server.Hostname}) is back online.",
            CreatedAt = DateTime.UtcNow
        });

        await db.SaveChangesAsync(ct);

        await _eventBus.PublishAsync(new IncidentEnded(
            openIncident.Id, cluster.Id, server.Id,
            "ServerOffline", DateTime.UtcNow), ct);

        _logger.LogInformation(
            "Server {ServerId} back online, incident {IncidentId} resolved",
            server.Id, openIncident.Id);
    }

    private async Task CreateOfflineIncidentAsync(
        IBusinessDbContext db, Cluster cluster, Server server, CancellationToken ct)
    {
        var incident = new Incident
        {
            Id = Guid.NewGuid(),
            ClusterId = cluster.Id,
            ServerId = server.Id,
            Type = IncidentType.ServerOffline,
            Severity = AlertSeverity.Crit,
            IsGlobal = true,
            StartedAt = DateTime.UtcNow,
            MetadataJson = JsonSerializer.Serialize(new
            {
                server_name = server.Alias ?? server.Name,
                hostname = server.Hostname,
                threshold_seconds = cluster.OfflineThresholdSeconds
            })
        };

        db.Incidents.Add(incident);

        db.IncidentEvents.Add(new IncidentEvent
        {
            Id = Guid.NewGuid(),
            IncidentId = incident.Id,
            EventType = "ServerOffline",
            Message = $"Server {server.Alias ?? server.Name} ({server.Hostname}) went offline. "
                + $"Threshold: {cluster.OfflineThresholdSeconds}s.",
            CreatedAt = DateTime.UtcNow
        });

        await db.SaveChangesAsync(ct);

        await _audit.AppendAsync(
            cluster.Id, ActorType.System, "OfflineDetection",
            AuditAction.IncidentStart, "Incident", incident.Id.ToString(),
            metadataJson: incident.MetadataJson, ct: ct);

        await _eventBus.PublishAsync(new IncidentStarted(
            incident.Id, cluster.Id, server.Id, "ServerOffline",
            "Crit", true, incident.MetadataJson, DateTime.UtcNow), ct);

        var channels = await db.NotificationChannels
            .Where(c => c.UserId == cluster.OwnerId && c.Verified)
            .ToListAsync(ct);

        foreach (var channel in channels)
        {
            await _eventBus.PublishAsync(new NotificationRequest(
                Guid.NewGuid(), cluster.OwnerId, channel.Type.ToString(),
                $"Server Offline: {server.Alias ?? server.Name}",
                $"Server {server.Alias ?? server.Name} ({server.Hostname}) in cluster "
                    + $"{cluster.Name} is offline. "
                    + $"Threshold: {cluster.OfflineThresholdSeconds}s.",
                channel.ConfigJson, DateTime.UtcNow), ct);
        }

        _logger.LogWarning("Server {ServerId} detected offline", server.Id);
    }

    private async Task CheckOfflineServersAsync(CancellationToken ct)
    {
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<IBusinessDbContext>();

        var clusters = await db.Clusters.Include(c => c.Servers).ToListAsync(ct);

        foreach (var cluster in clusters)
        {
            foreach (var server in cluster.Servers)
            {
                var owner = await _sessionLease.GetOwnerAsync(server.Id, ct);

                if (owner is not null)
                {
                    await ResolveOfflineIncidentAsync(db, cluster, server, ct);
                    continue;
                }

                // Check if offline long enough based on threshold
                var threshold = TimeSpan.FromSeconds(cluster.OfflineThresholdSeconds);
                var lastSeen = server.LastSeenAt ?? server.CreatedAt;
                if (DateTime.UtcNow - lastSeen < threshold) continue;

                // Check if there's already an open offline incident
                var existingIncident = await db.Incidents
                    .FirstOrDefaultAsync(i =>
                        i.ServerId == server.Id &&
                        i.Type == IncidentType.ServerOffline &&
                        i.EndedAt == null, ct);

                if (existingIncident is not null) continue;

                await CreateOfflineIncidentAsync(db, cluster, server, ct);
            }
        }
    }
}
