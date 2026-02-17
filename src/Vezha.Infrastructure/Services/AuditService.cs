using MassTransit;
using Vezha.Domain.Enums;
using Vezha.Domain.Interfaces;
using Vezha.Domain.Messages;

namespace Vezha.Infrastructure.Services;

public class AuditService : IAuditService
{
    private readonly IPublishEndpoint _publishEndpoint;

    public AuditService(IPublishEndpoint publishEndpoint)
    {
        _publishEndpoint = publishEndpoint;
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
        await _publishEndpoint.Publish(new AuditAppend(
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
