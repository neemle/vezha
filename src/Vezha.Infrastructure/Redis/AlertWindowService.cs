using System.Text.Json;
using Microsoft.Extensions.Configuration;
using StackExchange.Redis;
using Vezha.Domain.Interfaces;

namespace Vezha.Infrastructure.Redis;

public class AlertWindowService : IAlertWindowService
{
    private readonly IConnectionMultiplexer _redis;
    private readonly int _defaultWindowSeconds;

    public AlertWindowService(IConnectionMultiplexer redis, IConfiguration configuration)
    {
        _redis = redis;
        _defaultWindowSeconds = configuration.GetValue("DEFAULT_METRIC_WINDOW_SECONDS", 10);
    }

    private static string WindowKey(Guid clusterId, Guid serverId, string metricKey, string dimHash)
        => $"win:{clusterId}:{serverId}:{metricKey}:{dimHash}";

    private static string ConfigKey(Guid clusterId)
        => $"cfg:win:{clusterId}";

    public async Task<WindowState?> GetWindowAsync(Guid clusterId, Guid serverId, string metricKey, string dimHash, CancellationToken ct = default)
    {
        var db = _redis.GetDatabase();
        var key = WindowKey(clusterId, serverId, metricKey, dimHash);

        var hash = await db.HashGetAllAsync(key);
        if (hash.Length == 0) return null;

        var dict = hash.ToDictionary(e => e.Name.ToString(), e => e.Value.ToString());

        var windowSize = int.Parse(dict.GetValueOrDefault("w", _defaultWindowSeconds.ToString()));
        var idx = int.Parse(dict.GetValueOrDefault("idx", "0"));
        var ringJson = dict.GetValueOrDefault("ring", "");
        var ring = string.IsNullOrEmpty(ringJson)
            ? new double[windowSize]
            : JsonSerializer.Deserialize<double[]>(ringJson) ?? new double[windowSize];

        return new WindowState(
            Sum: double.Parse(dict.GetValueOrDefault("sum", "0")),
            Count: int.Parse(dict.GetValueOrDefault("count", "0")),
            WindowSize: windowSize,
            Idx: idx,
            LastSessionId: dict.GetValueOrDefault("last_session_id"),
            LastSeq: ulong.Parse(dict.GetValueOrDefault("last_seq", "0")),
            Ring: ring
        );
    }

    public async Task SetWindowAsync(Guid clusterId, Guid serverId, string metricKey, string dimHash, WindowState state, CancellationToken ct = default)
    {
        var db = _redis.GetDatabase();
        var key = WindowKey(clusterId, serverId, metricKey, dimHash);

        var entries = new HashEntry[]
        {
            new("sum", state.Sum.ToString("G17")),
            new("count", state.Count.ToString()),
            new("w", state.WindowSize.ToString()),
            new("idx", state.Idx.ToString()),
            new("last_session_id", state.LastSessionId ?? ""),
            new("last_seq", state.LastSeq.ToString()),
            new("ring", JsonSerializer.Serialize(state.Ring)),
        };

        await db.HashSetAsync(key, entries);
        await db.KeyExpireAsync(key, TimeSpan.FromMinutes(10));
    }

    public async Task ResetWindowAsync(Guid clusterId, Guid serverId, string metricKey, string dimHash, CancellationToken ct = default)
    {
        var db = _redis.GetDatabase();
        await db.KeyDeleteAsync(WindowKey(clusterId, serverId, metricKey, dimHash));
    }

    public async Task<int> GetMetricWindowSecondsAsync(Guid clusterId, string metricKey, CancellationToken ct = default)
    {
        var db = _redis.GetDatabase();
        var value = await db.HashGetAsync(ConfigKey(clusterId), metricKey);
        if (value.HasValue && int.TryParse((string?)value, out var seconds))
            return seconds;
        return _defaultWindowSeconds;
    }

    public async Task SyncMetricWindowConfigAsync(Guid clusterId, string? metricWindowConfigJson, CancellationToken ct = default)
    {
        var db = _redis.GetDatabase();
        var key = ConfigKey(clusterId);

        await db.KeyDeleteAsync(key);

        if (string.IsNullOrWhiteSpace(metricWindowConfigJson))
            return;

        var config = JsonSerializer.Deserialize<Dictionary<string, int>>(metricWindowConfigJson);
        if (config is null || config.Count == 0)
            return;

        var entries = config
            .Select(kvp => new HashEntry(kvp.Key, kvp.Value.ToString()))
            .ToArray();

        await db.HashSetAsync(key, entries);
    }
}
