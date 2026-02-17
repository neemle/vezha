namespace Vezha.Domain.Entities;

public class IncidentEvent
{
    public Guid Id { get; set; }
    public Guid IncidentId { get; set; }
    public string EventType { get; set; } = string.Empty;
    public string Message { get; set; } = string.Empty;
    public DateTime CreatedAt { get; set; }

    public Incident Incident { get; set; } = null!;
}
