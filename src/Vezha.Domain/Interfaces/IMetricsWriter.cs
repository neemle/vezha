namespace Vezha.Domain.Interfaces;

public record HostMetricRow(
    DateTime Time,
    Guid ServerId,
    string MetricKey,
    string? LabelsJson,
    double Value
);

public record ProcessMetricRow(
    DateTime Time,
    Guid ServerId,
    string GroupKind,
    string GroupId,
    string? LabelsJson,
    string MetricKey,
    double Value
);

public interface IMetricsWriter
{
    Task WriteHostMetricsAsync(IReadOnlyList<HostMetricRow> rows, CancellationToken ct = default);
    Task WriteProcessMetricsAsync(IReadOnlyList<ProcessMetricRow> rows, CancellationToken ct = default);
}
