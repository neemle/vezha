namespace Vezha.Domain.Messages;

public record AuditAppend(
    Guid ClusterId,
    string ActorType,
    string ActorId,
    string Action,
    string ResourceType,
    string ResourceId,
    string? MetadataJson,
    string? Ip,
    DateTime Timestamp
);
