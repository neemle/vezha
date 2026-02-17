namespace Vezha.Domain.Interfaces;

public record LatestHostMetric(Guid ServerId, string MetricKey, double Value, DateTime Time);
public record LatestProcessMetric(Guid ServerId, string GroupKind, string GroupId, string MetricKey, double Value, DateTime Time);

public interface IMetricsReader
{
    Task<IReadOnlyList<LatestHostMetric>> GetLatestHostMetricsAsync(IEnumerable<Guid> serverIds, CancellationToken ct = default);
    Task<IReadOnlyList<LatestProcessMetric>> GetLatestProcessMetricsAsync(IEnumerable<Guid> serverIds, CancellationToken ct = default);
}
