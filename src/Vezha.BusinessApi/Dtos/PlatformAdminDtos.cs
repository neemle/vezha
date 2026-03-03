using System.ComponentModel.DataAnnotations;

namespace Vezha.BusinessApi.Dtos;

public record UpdateLicenseRequest(
    [Required] string LicenseLevel,
    DateTime? LicenseExpiresAt
);

public record SetPlatformPauseRequest(
    bool Paused
);

public record CreateGeoBlockRequest(
    [Required] Guid CustomerId,
    [Required] string Level,
    [Required] string Code
);

public record GeoBlockResponse(
    Guid Id,
    Guid CustomerId,
    string Level,
    string Code,
    DateTime CreatedAt
);

public record CustomerResponse(
    Guid Id,
    string Name,
    string LicenseLevel,
    DateTime? LicenseExpiresAt,
    bool PlatformPaused,
    DateTime CreatedAt,
    bool IsInGracePeriod,
    string EffectiveLicenseLevel
);

public record UserLicenseResponse(
    Guid Id,
    string Email,
    string Name,
    string LicenseLevel,
    DateTime? LicenseExpiresAt,
    bool PlatformPaused,
    string IpMismatchPolicy,
    DateTime CreatedAt,
    bool IsInGracePeriod,
    string EffectiveLicenseLevel
);

public record UpdateIpPolicyRequest(
    [Required] string IpMismatchPolicy
);

public record CreateGeoBlockByUserRequest(
    [Required] Guid UserId,
    [Required] string Level,
    [Required] string Code
);

// ── License management DTOs ──

public record CreateLicenseRequest(
    [Required] Guid CustomerId,
    [Required] string Level,
    [Required][Range(1, 120)] int DurationMonths,
    DateOnly? StartDate
);

public record LicenseResponse(
    Guid Id,
    Guid CustomerId,
    string Level,
    DateOnly StartDate,
    int DurationMonths,
    DateOnly EndDate,
    DateTime? PausedAt,
    string? PauseReason,
    Guid CreatedByUserId,
    DateTime CreatedAt,
    bool IsActive,
    DateTime? CancelledAt,
    string? CancelReason,
    string? CancelComment,
    DateTime? DeletedAt
);

public record PauseLicenseRequest(
    [Required][StringLength(500, MinimumLength = 1)] string Reason
);

public record ServerLicenseAssignmentResponse(
    Guid Id,
    Guid ServerId,
    Guid LicenseId,
    DateOnly ActivatesAt,
    DateOnly? DeactivatedAt,
    bool IsPending,
    string Level,
    int DurationMonths,
    DateOnly EndDate
);

public record AssignLicenseRequest(
    [Required] Guid LicenseId
);

public record DailyLicenseLogResponse(
    Guid Id,
    Guid ServerId,
    string ServerName,
    Guid? LicenseId,
    DateOnly Date,
    string Level
);

public record IssueLicenseToServerRequest(
    [Required] string Level,
    [Required] DateOnly StartDate,
    [Required] DateOnly EndDate
);

public record CancelLicenseRequest(
    [Required] string Reason,
    string? Comment
);

public record AdminClusterDetailResponse(
    Guid Id,
    string Name,
    Guid OwnerId,
    string OwnerEmail,
    Guid CustomerId,
    string CustomerName,
    DateTime CreatedAt,
    List<AdminServerSummary> Servers
);

public record AdminServerSummary(
    Guid Id,
    string Name,
    string? Hostname,
    string? Os,
    DateTime? LastSeenAt,
    string? ActiveLicenseLevel,
    Guid? ActiveLicenseId
);
