using Vezha.Domain.Enums;

namespace Vezha.Domain.Entities;

public class User
{
    public Guid Id { get; set; }
    public string Email { get; set; } = string.Empty;
    public string PasswordHash { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public bool IsPlatformAdmin { get; set; }
    public LicenseLevel LicenseLevel { get; set; }
    public DateTime? LicenseExpiresAt { get; set; }
    public bool PlatformPaused { get; set; }
    public IpMismatchPolicy IpMismatchPolicy { get; set; } = IpMismatchPolicy.Reject;
    public DateTime CreatedAt { get; set; }
    public DateTime UpdatedAt { get; set; }

    public ICollection<Cluster> OwnedClusters { get; set; } = new List<Cluster>();
    public ICollection<GeoBlock> GeoBlocks { get; set; } = new List<GeoBlock>();
    public ICollection<ClusterAccessGrant> ClusterAccessGrants { get; set; } = new List<ClusterAccessGrant>();
    public ICollection<AlertRule> AlertRules { get; set; } = new List<AlertRule>();
    public ICollection<NotificationChannel> NotificationChannels { get; set; } = new List<NotificationChannel>();
}
