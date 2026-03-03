namespace Vezha.Domain.Entities;

public class User
{
    public Guid Id { get; set; }
    public string Email { get; set; } = string.Empty;
    public string PasswordHash { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public bool IsPlatformAdmin { get; set; }
    public Guid CustomerId { get; set; }
    public DateTime CreatedAt { get; set; }
    public DateTime UpdatedAt { get; set; }

    public Customer Customer { get; set; } = null!;
    public ICollection<Cluster> OwnedClusters { get; set; } = new List<Cluster>();
    public ICollection<ClusterAccessGrant> ClusterAccessGrants { get; set; } = new List<ClusterAccessGrant>();
    public ICollection<AlertRule> AlertRules { get; set; } = new List<AlertRule>();
    public ICollection<NotificationChannel> NotificationChannels { get; set; } = new List<NotificationChannel>();
    public ICollection<AlertRuleGroup> AlertRuleGroups { get; set; } = new List<AlertRuleGroup>();
    public ICollection<ProcessFavorite> ProcessFavorites { get; set; } = new List<ProcessFavorite>();
}
