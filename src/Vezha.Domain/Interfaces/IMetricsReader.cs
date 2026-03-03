namespace Vezha.Domain.Interfaces;

public record LatestHostMetric(Guid ServerId, string MetricKey, double Value, DateTime Time);
public record LatestProcessMetric(Guid ServerId, string GroupKind, string GroupId, string MetricKey, double Value, DateTime Time);
public record HistoricalHostMetric(DateTime Bucket, string MetricKey, double Value);
public record HistoricalProcessMetric(DateTime Bucket, string GroupKind, string GroupId, string MetricKey, double Value);

public interface IMetricsReader
{
    Task<IReadOnlyList<LatestHostMetric>> GetLatestHostMetricsAsync(IEnumerable<Guid> serverIds, DateTime since, CancellationToken ct = default);
    Task<IReadOnlyList<LatestProcessMetric>> GetLatestProcessMetricsAsync(IEnumerable<Guid> serverIds, DateTime since, CancellationToken ct = default);

    Task<IReadOnlyList<HistoricalHostMetric>> GetHistoricalHostMetricsAsync(
        Guid serverId, DateTime from, DateTime to, TimeSpan interval, CancellationToken ct = default);

    Task<IReadOnlyList<HistoricalProcessMetric>> GetHistoricalProcessMetricsAsync(
        Guid serverId, DateTime from, DateTime to, TimeSpan interval, CancellationToken ct = default);
}
