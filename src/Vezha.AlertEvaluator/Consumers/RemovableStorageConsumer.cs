using System.Text.Json;
using MassTransit;
using Microsoft.EntityFrameworkCore;
using Vezha.Domain.Entities;
using Vezha.Domain.Enums;
using Vezha.Domain.Interfaces;
using Vezha.Domain.Messages;

namespace Vezha.AlertEvaluator.Consumers;

public class RemovableStorageConsumer : IConsumer<RemovableStorageEventMessage>
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly IPublishEndpoint _publishEndpoint;
    private readonly ILogger<RemovableStorageConsumer> _logger;

    public RemovableStorageConsumer(
        IServiceScopeFactory scopeFactory,
        IPublishEndpoint publishEndpoint,
        ILogger<RemovableStorageConsumer> logger)
    {
        _scopeFactory = scopeFactory;
        _publishEndpoint = publishEndpoint;
        _logger = logger;
    }

    public async Task Consume(ConsumeContext<RemovableStorageEventMessage> context)
    {
        var msg = context.Message;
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
        await db.SaveChangesAsync(context.CancellationToken);

        await _publishEndpoint.Publish(new IncidentStarted(
            incident.Id, msg.ClusterId, msg.ServerId,
            "RemovableStorageChange", "Warn", true, incident.MetadataJson, DateTime.UtcNow),
            context.CancellationToken);
    }
}
