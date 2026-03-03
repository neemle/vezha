using System.ComponentModel.DataAnnotations;

namespace Vezha.BusinessApi.Dtos;

public record CreateClusterRequest(
    [Required] string Name,
    int? OfflineThresholdSeconds
);

public record UpdateClusterRequest(
    string? Name,
    int? OfflineThresholdSeconds,
    string? MetricWindowConfigJson,
    string[]? SelectedCharts
);

public record ClusterResponse(
    Guid Id,
    Guid OwnerId,
    string Name,
    int OfflineThresholdSeconds,
    DateTime CreatedAt,
    string[]? SelectedCharts
);

public record AddClusterMemberRequest(
    [Required][EmailAddress] string Email,
    [Required] string Role
);

public record UpdateClusterInvitationRequest(
    [Required] string Role
);

public record ClusterInvitationResponse(
    Guid Id,
    Guid ClusterId,
    string Email,
    string Role,
    Guid InvitedByUserId,
    DateTime CreatedAt
);

public record ClusterMemberResponse(
    Guid UserId,
    string Email,
    string Name,
    string Role,
    DateTime CreatedAt
);
