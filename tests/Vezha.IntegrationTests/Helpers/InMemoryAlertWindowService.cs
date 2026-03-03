using System.Collections.Concurrent;
using Vezha.Domain.Interfaces;

namespace Vezha.IntegrationTests.Helpers;

public class InMemoryAlertWindowService : IAlertWindowService
{
    private readonly ConcurrentDictionary<string, WindowState> _windows = new();

    private static string MakeKey(Guid clusterId, Guid serverId, string metricKey, string dimHash)
        => $"{clusterId}:{serverId}:{metricKey}:{dimHash}";

    public Task<WindowState?> GetWindowAsync(Guid clusterId, Guid serverId, string metricKey, string dimHash, CancellationToken ct = default)
    {
        _windows.TryGetValue(MakeKey(clusterId, serverId, metricKey, dimHash), out var state);
        return Task.FromResult(state);
    }

    public Task SetWindowAsync(Guid clusterId, Guid serverId, string metricKey, string dimHash, WindowState state, CancellationToken ct = default)
    {
        _windows[MakeKey(clusterId, serverId, metricKey, dimHash)] = state;
        return Task.CompletedTask;
    }

    public Task ResetWindowAsync(Guid clusterId, Guid serverId, string metricKey, string dimHash, CancellationToken ct = default)
    {
        _windows.TryRemove(MakeKey(clusterId, serverId, metricKey, dimHash), out _);
        return Task.CompletedTask;
    }

    public Task<int> GetMetricWindowSecondsAsync(Guid clusterId, string metricKey, CancellationToken ct = default)
    {
        return Task.FromResult(10);
    }

    public Task SyncMetricWindowConfigAsync(Guid clusterId, string? metricWindowConfigJson, CancellationToken ct = default)
    {
        return Task.CompletedTask;
    }
}
