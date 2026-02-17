namespace Vezha.Domain.Messages;

public record UserSessionEventMessage(
    Guid ServerId,
    Guid ClusterId,
    string SessionId,
    string EventType,
    string Username,
    string Method,
    string SourceIp,
    string LogonId,
    DateTime Timestamp
);

public record RemovableStorageEventMessage(
    Guid ServerId,
    Guid ClusterId,
    string SessionId,
    string EventType,
    string DeviceId,
    string Mountpoint,
    string FsType,
    long TotalBytes,
    long FreeBytes,
    long FreeDeltaBytes,
    bool FreeDeltaAvailable,
    DateTime Timestamp
);
