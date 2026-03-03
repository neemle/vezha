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
    Guid? TargetUserId = null,
    Guid? GroupId = null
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
    string? ChannelsJson,
    Guid? GroupId = null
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
    Guid? TargetUserId = null,
    Guid? GroupId = null
);

public record CreateAlertRuleGroupRequest(
    [Required] Guid ClusterId,
    [Required] string Name,
    int? CooldownSeconds,
    string? ChannelsJson
);

public record UpdateAlertRuleGroupRequest(
    string? Name,
    int? CooldownSeconds,
    string? ChannelsJson
);

public record AlertRuleGroupResponse(
    Guid Id,
    Guid UserId,
    Guid ClusterId,
    string Name,
    int CooldownSeconds,
    string? ChannelsJson,
    DateTime CreatedAt,
    List<AlertRuleResponse> Rules
);

public record CreateProcessFavoriteRequest(
    [Required] Guid ClusterId,
    [Required] string CmdlinePattern,
    [Required] string DisplayName
);

public record ProcessFavoriteResponse(
    Guid Id,
    Guid UserId,
    Guid ClusterId,
    string CmdlinePattern,
    string DisplayName,
    DateTime CreatedAt
);
