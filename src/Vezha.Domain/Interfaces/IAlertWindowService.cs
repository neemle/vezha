namespace Vezha.Domain.Interfaces;

public record WindowState(
    double Sum,
    int Count,
    int WindowSize,
    int Idx,
    string? LastSessionId,
    ulong LastSeq,
    double[] Ring
);

public interface IAlertWindowService
{
    Task<WindowState?> GetWindowAsync(Guid clusterId, Guid serverId, string metricKey, string dimHash, CancellationToken ct = default);
    Task SetWindowAsync(Guid clusterId, Guid serverId, string metricKey, string dimHash, WindowState state, CancellationToken ct = default);
    Task ResetWindowAsync(Guid clusterId, Guid serverId, string metricKey, string dimHash, CancellationToken ct = default);
    Task<int> GetMetricWindowSecondsAsync(Guid clusterId, string metricKey, CancellationToken ct = default);
    Task SyncMetricWindowConfigAsync(Guid clusterId, string? metricWindowConfigJson, CancellationToken ct = default);
}
