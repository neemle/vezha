using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using MassTransit;
using Vezha.Domain.Entities;
using Vezha.Domain.Enums;
using Vezha.Domain.Interfaces;
using Vezha.Domain.Messages;

namespace Vezha.AlertEvaluator.Services;

public class OfflineDetectionService : BackgroundService
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ISessionLeaseService _sessionLease;
    private readonly IPublishEndpoint _publishEndpoint;
    private readonly ILogger<OfflineDetectionService> _logger;

    public OfflineDetectionService(
        IServiceScopeFactory scopeFactory,
        ISessionLeaseService sessionLease,
        IPublishEndpoint publishEndpoint,
        ILogger<OfflineDetectionService> logger)
    {
        _scopeFactory = scopeFactory;
        _sessionLease = sessionLease;
        _publishEndpoint = publishEndpoint;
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
                if (owner is not null) continue;

                // Check if there's already an open offline incident
                var existingIncident = await db.Incidents
                    .FirstOrDefaultAsync(i =>
                        i.ServerId == server.Id &&
                        i.Type == IncidentType.ServerOffline &&
                        i.EndedAt == null, ct);

                if (existingIncident is not null) continue;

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
                        server_name = server.Name,
                        hostname = server.Hostname,
                        threshold_seconds = cluster.OfflineThresholdSeconds
                    })
                };

                db.Incidents.Add(incident);
                await db.SaveChangesAsync(ct);

                await _publishEndpoint.Publish(new IncidentStarted(
                    incident.Id, cluster.Id, server.Id, "ServerOffline",
                    "Crit", true, incident.MetadataJson, DateTime.UtcNow), ct);

                // Send notification requests to cluster owner's verified channels
                var channels = await db.NotificationChannels
                    .Where(c => c.UserId == cluster.OwnerId && c.Verified)
                    .ToListAsync(ct);

                foreach (var channel in channels)
                {
                    await _publishEndpoint.Publish(new NotificationRequest(
                        Guid.NewGuid(), cluster.OwnerId, channel.Type.ToString(),
                        $"Server Offline: {server.Name}",
                        $"Server {server.Name} ({server.Hostname}) in cluster {cluster.Name} is offline. Threshold: {cluster.OfflineThresholdSeconds}s.",
                        channel.ConfigJson, DateTime.UtcNow), ct);
                }

                _logger.LogWarning("Server {ServerId} detected offline", server.Id);
            }
        }
    }
}
