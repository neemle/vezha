using System.Text.Json;
using StackExchange.Redis;
using Vezha.Domain.Interfaces;

namespace Vezha.Infrastructure.Redis;

public class ConfigCacheService : IConfigCacheService
{
    private readonly IConnectionMultiplexer _redis;
    private const string Prefix = "config:";

    public ConfigCacheService(IConnectionMultiplexer redis)
    {
        _redis = redis;
    }

    public async Task<string?> GetAsync(string key, CancellationToken ct = default)
    {
        var db = _redis.GetDatabase();
        var value = await db.StringGetAsync(Prefix + key);
        return value.HasValue ? value.ToString() : null;
    }

    public async Task SetAsync(string key, string value, TimeSpan? expiry = null, CancellationToken ct = default)
    {
        var db = _redis.GetDatabase();
        await db.StringSetAsync(Prefix + key, value, expiry);
    }

    public async Task RemoveAsync(string key, CancellationToken ct = default)
    {
        var db = _redis.GetDatabase();
        await db.KeyDeleteAsync(Prefix + key);
    }

    public async Task<T?> GetJsonAsync<T>(string key, CancellationToken ct = default) where T : class
    {
        var json = await GetAsync(key, ct);
        if (json is null) return null;
        return JsonSerializer.Deserialize<T>(json);
    }

    public async Task SetJsonAsync<T>(string key, T value, TimeSpan? expiry = null, CancellationToken ct = default) where T : class
    {
        var json = JsonSerializer.Serialize(value);
        await SetAsync(key, json, expiry, ct);
    }
}
