namespace Vezha.Domain.Entities;

public class Cluster
{
    public Guid Id { get; set; }
    public Guid OwnerId { get; set; }
    public string Name { get; set; } = string.Empty;
    public int OfflineThresholdSeconds { get; set; } = 60;
    public string? MetricWindowConfigJson { get; set; }
    public string? SelectedChartsJson { get; set; }
    public DateTime CreatedAt { get; set; }

    public User Owner { get; set; } = null!;
    public ICollection<Server> Servers { get; set; } = new List<Server>();
    public ICollection<ClusterAccessGrant> AccessGrants { get; set; } = new List<ClusterAccessGrant>();
    public ICollection<AlertRule> AlertRules { get; set; } = new List<AlertRule>();
    public ICollection<Incident> Incidents { get; set; } = new List<Incident>();
    public ICollection<ClusterInvitation> Invitations { get; set; } = new List<ClusterInvitation>();
}
