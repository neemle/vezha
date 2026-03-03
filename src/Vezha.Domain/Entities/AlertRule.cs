using Vezha.Domain.Enums;

namespace Vezha.Domain.Entities;

public class AlertRule
{
    public Guid Id { get; set; }
    public Guid UserId { get; set; }
    public Guid ClusterId { get; set; }
    public string MetricKey { get; set; } = string.Empty;
    public string? DimensionFilterJson { get; set; }
    public AlertComparator Comparator { get; set; }
    public bool WarnEnabled { get; set; }
    public double? WarnThreshold { get; set; }
    public bool CritEnabled { get; set; }
    public double? CritThreshold { get; set; }
    public int CooldownSeconds { get; set; } = 300;
    public string? ChannelsJson { get; set; }
    public Guid? TargetUserId { get; set; }
    public Guid? GroupId { get; set; }
    public DateTime CreatedAt { get; set; }

    public User User { get; set; } = null!;
    public Cluster Cluster { get; set; } = null!;
    public User? TargetUser { get; set; }
    public AlertRuleGroup? Group { get; set; }
}
