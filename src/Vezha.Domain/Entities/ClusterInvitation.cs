using Vezha.Domain.Enums;

namespace Vezha.Domain.Entities;

public class ClusterInvitation
{
    public Guid Id { get; set; }
    public Guid ClusterId { get; set; }
    public string Email { get; set; } = string.Empty;
    public ClusterRole Role { get; set; }
    public Guid InvitedByUserId { get; set; }
    public DateTime CreatedAt { get; set; }

    public Cluster Cluster { get; set; } = null!;
    public User InvitedByUser { get; set; } = null!;
}
