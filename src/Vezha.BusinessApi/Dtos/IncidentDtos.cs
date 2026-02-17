namespace Vezha.BusinessApi.Dtos;

public record IncidentResponse(
    Guid Id,
    Guid ClusterId,
    Guid? ServerId,
    string Type,
    string Severity,
    bool IsGlobal,
    DateTime StartedAt,
    DateTime? EndedAt,
    string? MetadataJson
);

public record IncidentEventResponse(
    Guid Id,
    string EventType,
    string Message,
    DateTime CreatedAt
);
