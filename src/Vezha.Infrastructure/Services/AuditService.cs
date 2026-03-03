using Vezha.Domain.Enums;
using Vezha.Domain.Interfaces;
using Vezha.Domain.Messages;

namespace Vezha.Infrastructure.Services;

public class AuditService : IAuditService
{
    private readonly IEventBus _eventBus;

    public AuditService(IEventBus eventBus)
    {
        _eventBus = eventBus;
    }

    public async Task AppendAsync(
        Guid clusterId,
        ActorType actorType,
        string actorId,
        AuditAction action,
        string resourceType,
        string resourceId,
        string? metadataJson = null,
        string? ip = null,
        CancellationToken ct = default)
    {
        await _eventBus.PublishAsync(new AuditAppend(
            ClusterId: clusterId,
            ActorType: actorType.ToString(),
            ActorId: actorId,
            Action: action.ToString(),
            ResourceType: resourceType,
            ResourceId: resourceId,
            MetadataJson: metadataJson,
            Ip: ip,
            Timestamp: DateTime.UtcNow
        ), ct);
    }
}
