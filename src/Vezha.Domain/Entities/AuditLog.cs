using Vezha.Domain.Enums;

namespace Vezha.Domain.Entities;

public class AuditLog
{
    public Guid Id { get; set; }
    public Guid ClusterId { get; set; }
    public ActorType ActorType { get; set; }
    public string ActorId { get; set; } = string.Empty;
    public AuditAction Action { get; set; }
    public string ResourceType { get; set; } = string.Empty;
    public string ResourceId { get; set; } = string.Empty;
    public string? MetadataJson { get; set; }
    public string? Ip { get; set; }
    public DateTime CreatedAt { get; set; }
}
