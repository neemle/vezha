namespace Vezha.Domain.Messages;

public record IncidentStarted(
    Guid IncidentId,
    Guid ClusterId,
    Guid? ServerId,
    string Type,
    string Severity,
    bool IsGlobal,
    string? MetadataJson,
    DateTime Timestamp
);

public record IncidentEnded(
    Guid IncidentId,
    Guid ClusterId,
    Guid? ServerId,
    string Type,
    DateTime Timestamp
);
