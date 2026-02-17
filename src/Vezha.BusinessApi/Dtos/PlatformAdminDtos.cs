using System.ComponentModel.DataAnnotations;

namespace Vezha.BusinessApi.Dtos;

public record UpdateLicenseRequest(
    [Required] string LicenseLevel,
    DateTime? LicenseExpiresAt
);

public record SetPlatformPauseRequest(
    bool Paused
);

public record UpdateIpPolicyRequest(
    [Required] string IpMismatchPolicy
);

public record CreateGeoBlockRequest(
    [Required] Guid UserId,
    [Required] string Level,
    [Required] string Code
);

public record GeoBlockResponse(
    Guid Id,
    Guid UserId,
    string Level,
    string Code,
    DateTime CreatedAt
);

public record UserLicenseResponse(
    Guid Id,
    string Email,
    string Name,
    string LicenseLevel,
    DateTime? LicenseExpiresAt,
    bool PlatformPaused,
    string IpMismatchPolicy,
    DateTime CreatedAt
);
