using Vezha.Domain.Enums;

namespace Vezha.Domain.Entities;

public class ClusterAccessGrant
{
    public Guid Id { get; set; }
    public Guid ClusterId { get; set; }
    public Guid UserId { get; set; }
    public ClusterRole Role { get; set; }
    public DateTime CreatedAt { get; set; }

    public Cluster Cluster { get; set; } = null!;
    public User User { get; set; } = null!;
}
