namespace Vezha.Domain.Interfaces;

public interface IConfigCacheService
{
    Task<string?> GetAsync(string key, CancellationToken ct = default);
    Task SetAsync(string key, string value, TimeSpan? expiry = null, CancellationToken ct = default);
    Task RemoveAsync(string key, CancellationToken ct = default);
    Task<T?> GetJsonAsync<T>(string key, CancellationToken ct = default) where T : class;
    Task SetJsonAsync<T>(string key, T value, TimeSpan? expiry = null, CancellationToken ct = default) where T : class;
}
