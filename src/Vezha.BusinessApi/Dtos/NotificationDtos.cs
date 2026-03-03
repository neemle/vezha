using System.ComponentModel.DataAnnotations;

namespace Vezha.BusinessApi.Dtos;

public record CreateNotificationChannelRequest(
    [Required] string Type,
    string? ConfigJson
);

public record NotificationChannelResponse(
    Guid Id,
    Guid UserId,
    string Type,
    string? ConfigJson,
    string? DisplayName,
    bool Verified
);

public record UpdateChannelDisplayNameRequest(
    [Required] string DisplayName
);

public record TelegramLinkResponse(
    string Token,
    DateTime ExpiresAt
);
