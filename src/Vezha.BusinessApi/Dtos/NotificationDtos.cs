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
    bool Verified
);

public record TelegramLinkResponse(
    string Token,
    DateTime ExpiresAt
);
