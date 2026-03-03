using Vezha.Domain.Enums;

namespace Vezha.Domain.Entities;

public class NotificationChannel
{
    public Guid Id { get; set; }
    public Guid UserId { get; set; }
    public NotificationChannelType Type { get; set; }
    public string? ConfigJson { get; set; }
    public string? DisplayName { get; set; }
    public bool Verified { get; set; }

    public User User { get; set; } = null!;
}
