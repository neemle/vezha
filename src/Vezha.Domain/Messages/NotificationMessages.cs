namespace Vezha.Domain.Messages;

public record NotificationRequest(
    Guid NotificationId,
    Guid UserId,
    string ChannelType,
    string Subject,
    string Body,
    string? ConfigJson,
    DateTime Timestamp
);

public record NotificationResult(
    Guid NotificationId,
    bool Success,
    string? Error,
    DateTime Timestamp
);
