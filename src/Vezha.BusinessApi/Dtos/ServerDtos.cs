namespace Vezha.BusinessApi.Dtos;

public record ServerResponse(
    Guid Id,
    Guid ClusterId,
    string Name,
    string Hostname,
    string Os,
    string? PinnedIp,
    bool PlatformPaused,
    string IngestMode,
    DateTime CreatedAt
);

public record GenerateOtpResponse(
    string Otp,
    DateTime ExpiresAt,
    Guid? ServerId
);

public record UpdateServerRequest(
    string? Name,
    string? IngestMode
);

public record PauseServerRequest(
    bool PlatformPaused
);
