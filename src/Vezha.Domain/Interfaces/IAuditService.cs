using Vezha.Domain.Enums;

namespace Vezha.Domain.Interfaces;

public interface IAuditService
{
    Task AppendAsync(
        Guid clusterId,
        ActorType actorType,
        string actorId,
        AuditAction action,
        string resourceType,
        string resourceId,
        string? metadataJson = null,
        string? ip = null,
        CancellationToken ct = default);
}
