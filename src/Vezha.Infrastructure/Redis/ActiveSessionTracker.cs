using StackExchange.Redis;
using Vezha.Domain.Interfaces;

namespace Vezha.Infrastructure.Redis;

public class ActiveSessionTracker : IActiveSessionTracker
{
    private readonly IConnectionMultiplexer _redis;

    public ActiveSessionTracker(IConnectionMultiplexer redis)
    {
        _redis = redis;
    }

    private static string Key(string sessionType) => $"active:{sessionType}:sessions";

    public async Task TrackStartAsync(string sessionType, string sessionId, CancellationToken ct = default)
    {
        var db = _redis.GetDatabase();
        await db.SetAddAsync(Key(sessionType), sessionId);
    }

    public async Task TrackEndAsync(string sessionType, string sessionId, CancellationToken ct = default)
    {
        var db = _redis.GetDatabase();
        await db.SetRemoveAsync(Key(sessionType), sessionId);
    }

    public async Task<long> GetActiveCountAsync(string sessionType, CancellationToken ct = default)
    {
        var db = _redis.GetDatabase();
        return await db.SetLengthAsync(Key(sessionType));
    }
}
