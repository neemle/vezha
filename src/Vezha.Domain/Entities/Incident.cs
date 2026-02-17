using Vezha.Domain.Enums;

namespace Vezha.Domain.Entities;

public class Incident
{
    public Guid Id { get; set; }
    public Guid ClusterId { get; set; }
    public Guid? ServerId { get; set; }
    public IncidentType Type { get; set; }
    public AlertSeverity Severity { get; set; }
    public bool IsGlobal { get; set; }
    public DateTime StartedAt { get; set; }
    public DateTime? EndedAt { get; set; }
    public string? MetadataJson { get; set; }

    public Cluster Cluster { get; set; } = null!;
    public Server? Server { get; set; }
    public ICollection<IncidentEvent> Events { get; set; } = new List<IncidentEvent>();
}
