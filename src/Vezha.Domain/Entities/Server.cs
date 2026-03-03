using Vezha.Domain.Enums;

namespace Vezha.Domain.Entities;

public class Server
{
    public Guid Id { get; set; }
    public Guid ClusterId { get; set; }
    public string Name { get; set; } = string.Empty;
    public string Hostname { get; set; } = string.Empty;
    public string Os { get; set; } = string.Empty;
    public string? PinnedIp { get; set; }
    public string? ObservedIp { get; set; }
    public string? AgentPublicIp { get; set; }
    public bool PlatformPaused { get; set; }
    public string? Alias { get; set; }
    public IngestMode IngestMode { get; set; } = IngestMode.Active;
    public DateTime? LastSeenAt { get; set; }
    public DateTime CreatedAt { get; set; }

    public Cluster Cluster { get; set; } = null!;
    public ICollection<ServerCertificate> Certificates { get; set; } = new List<ServerCertificate>();
    public ICollection<Incident> Incidents { get; set; } = new List<Incident>();
}
