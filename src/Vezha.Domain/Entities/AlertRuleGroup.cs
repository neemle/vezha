namespace Vezha.Domain.Entities;

public class AlertRuleGroup
{
    public Guid Id { get; set; }
    public Guid UserId { get; set; }
    public Guid ClusterId { get; set; }
    public string Name { get; set; } = string.Empty;
    public int CooldownSeconds { get; set; } = 300;
    public string? ChannelsJson { get; set; }
    public DateTime CreatedAt { get; set; }

    public User User { get; set; } = null!;
    public Cluster Cluster { get; set; } = null!;
    public ICollection<AlertRule> Rules { get; set; } = new List<AlertRule>();
}
