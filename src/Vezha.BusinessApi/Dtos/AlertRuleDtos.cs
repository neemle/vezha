using System.ComponentModel.DataAnnotations;

namespace Vezha.BusinessApi.Dtos;

public record CreateAlertRuleRequest(
    [Required] Guid ClusterId,
    [Required] string MetricKey,
    string? DimensionFilterJson,
    [Required] string Comparator,
    bool WarnEnabled,
    double? WarnThreshold,
    bool CritEnabled,
    double? CritThreshold,
    int? CooldownSeconds,
    string? ChannelsJson,
    Guid? TargetUserId = null
);

public record UpdateAlertRuleRequest(
    string? MetricKey,
    string? DimensionFilterJson,
    string? Comparator,
    bool? WarnEnabled,
    double? WarnThreshold,
    bool? CritEnabled,
    double? CritThreshold,
    int? CooldownSeconds,
    string? ChannelsJson
);

public record AlertRuleResponse(
    Guid Id,
    Guid UserId,
    Guid ClusterId,
    string MetricKey,
    string? DimensionFilterJson,
    string Comparator,
    bool WarnEnabled,
    double? WarnThreshold,
    bool CritEnabled,
    double? CritThreshold,
    int CooldownSeconds,
    string? ChannelsJson,
    DateTime CreatedAt,
    Guid? TargetUserId = null
);
