using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Vezha.Domain.Entities;
using Vezha.Domain.Enums;
using Vezha.Domain.Interfaces;
using Vezha.Domain.Messages;

namespace Vezha.AlertEvaluator.Consumers;

public class RemovableStorageConsumer : IMessageHandler<RemovableStorageEventMessage>
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly IEventBus _eventBus;
    private readonly ILogger<RemovableStorageConsumer> _logger;

    public RemovableStorageConsumer(
        IServiceScopeFactory scopeFactory,
        IEventBus eventBus,
        ILogger<RemovableStorageConsumer> logger)
    {
        _scopeFactory = scopeFactory;
        _eventBus = eventBus;
        _logger = logger;
    }

    public async Task HandleAsync(RemovableStorageEventMessage message, DateTime sentTime, CancellationToken ct)
    {
        var msg = message;
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<IBusinessDbContext>();

        var deltaText = msg.FreeDeltaAvailable
            ? $"free space changed by {msg.FreeDeltaBytes} bytes while mounted"
            : "free space delta not available";

        var incident = new Incident
        {
            Id = Guid.NewGuid(),
            ClusterId = msg.ClusterId,
            ServerId = msg.ServerId,
            Type = IncidentType.RemovableStorageChange,
            Severity = AlertSeverity.Warn,
            IsGlobal = true,
            StartedAt = msg.Timestamp,
            EndedAt = msg.Timestamp,
            MetadataJson = JsonSerializer.Serialize(new
            {
                event_type = msg.EventType,
                device_id = msg.DeviceId,
                mountpoint = msg.Mountpoint,
                fs_type = msg.FsType,
                total_bytes = msg.TotalBytes,
                free_bytes = msg.FreeBytes,
                free_delta_bytes = msg.FreeDeltaBytes,
                free_delta_available = msg.FreeDeltaAvailable,
                message = deltaText
            })
        };

        db.Incidents.Add(incident);

        var incidentEvent = new IncidentEvent
        {
            Id = Guid.NewGuid(),
            IncidentId = incident.Id,
            EventType = msg.EventType,
            Message = deltaText,
            CreatedAt = msg.Timestamp
        };

        db.IncidentEvents.Add(incidentEvent);
        await db.SaveChangesAsync(ct);

        await _eventBus.PublishAsync(new IncidentStarted(
            incident.Id, msg.ClusterId, msg.ServerId,
            "RemovableStorageChange", "Warn", true, incident.MetadataJson, DateTime.UtcNow),
            ct);

        await SendNotificationsAsync(
            db, msg, deltaText, ct);
    }

    private async Task SendNotificationsAsync(
        IBusinessDbContext db,
        RemovableStorageEventMessage msg,
        string deltaText,
        CancellationToken ct)
    {
        var cluster = await db.Clusters.FindAsync(
            new object[] { msg.ClusterId }, ct);
        if (cluster is null) return;

        var subject = $"Removable Storage: {msg.EventType} on {msg.DeviceId}";
        var body = $"Device {msg.DeviceId} at {msg.Mountpoint}: {deltaText}";

        await NotifyUserAsync(db, cluster.OwnerId, subject, body, ct);

        if (!cluster.GlobalIncidentNotifyAll) return;

        var memberIds = await db.ClusterAccessGrants
            .Where(g => g.ClusterId == cluster.Id
                && g.UserId != cluster.OwnerId)
            .Select(g => g.UserId)
            .ToListAsync(ct);

        foreach (var memberId in memberIds)
        {
            await NotifyUserAsync(db, memberId, subject, body, ct);
        }
    }

    private async Task NotifyUserAsync(
        IBusinessDbContext db,
        Guid userId,
        string subject,
        string body,
        CancellationToken ct)
    {
        var channels = await db.NotificationChannels
            .Where(c => c.UserId == userId && c.Verified)
            .ToListAsync(ct);

        foreach (var channel in channels)
        {
            await _eventBus.PublishAsync(new NotificationRequest(
                Guid.NewGuid(), userId, channel.Type.ToString(),
                subject, body, channel.ConfigJson, DateTime.UtcNow), ct);
        }
    }
}
