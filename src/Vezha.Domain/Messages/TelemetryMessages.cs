namespace Vezha.Domain.Messages;

public record TelemetryAccepted(
    Guid ServerId,
    Guid ClusterId,
    string SessionId,
    ulong Seq,
    DateTime Timestamp,
    IReadOnlyList<MetricPointMessage> Metrics,
    IReadOnlyList<ProcessGroupMessage> ProcessGroups
);

public record MetricPointMessage(
    string MetricKey,
    Dictionary<string, string> Labels,
    double Value
);

public record ProcessGroupMessage(
    string GroupKind,
    string GroupId,
    Dictionary<string, string> Labels,
    IReadOnlyList<MetricPointMessage> Metrics,
    bool IsWatched
);
