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
    DateTime CreatedAt,
    string EffectiveLicenseLevel = "Level360",
    string? Alias = null
);

public record GenerateOtpResponse(
    string Otp,
    DateTime ExpiresAt,
    Guid? ServerId
);

public record UpdateServerRequest(
    string? Name,
    string? IngestMode,
    string? Alias = null
);

public record PauseServerRequest(
    bool PlatformPaused
);

public record CreateWatchRequest(
    string GroupKind,
    string GroupId,
    bool IncludeChildren = false,
    int TtlSeconds = 300
);

public record WatchResponse(
    string WatchId,
    string GroupKind,
    string GroupId,
    bool IncludeChildren,
    DateTime ExpiresAt
);
