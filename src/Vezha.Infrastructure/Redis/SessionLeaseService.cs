using System.Runtime.CompilerServices;
using StackExchange.Redis;
using Vezha.Domain.Interfaces;

namespace Vezha.Infrastructure.Redis;

public class SessionLeaseService : ISessionLeaseService
{
    private readonly IConnectionMultiplexer _redis;
    private static readonly TimeSpan LeaseTtl = TimeSpan.FromSeconds(60);

    public SessionLeaseService(IConnectionMultiplexer redis)
    {
        _redis = redis;
    }

    private static string Key(Guid serverId) => $"sess:owner:{serverId}";

    public async Task<bool> TryAcquireAsync(
        Guid serverId, string ingressInstanceId, CancellationToken ct = default)
    {
        var db = _redis.GetDatabase();
        var key = Key(serverId);

        // "New wins" -- always set the new owner
        var existingOwner = await db.StringGetAsync(key);
        await db.StringSetAsync(key, ingressInstanceId, LeaseTtl);

        // Notify old owner to disconnect via pub/sub
        if (existingOwner.HasValue && existingOwner != ingressInstanceId)
        {
            var sub = _redis.GetSubscriber();
            await sub.PublishAsync(
                RedisChannel.Literal($"sess:evict:{existingOwner}"),
                serverId.ToString());
        }

        return true;
    }

    public async Task<bool> RenewAsync(Guid serverId, string ingressInstanceId, CancellationToken ct = default)
    {
        var db = _redis.GetDatabase();
        var key = Key(serverId);

        var currentOwner = await db.StringGetAsync(key);
        if (currentOwner != ingressInstanceId) return false;

        return await db.KeyExpireAsync(key, LeaseTtl);
    }

    public async Task ReleaseAsync(Guid serverId, string ingressInstanceId, CancellationToken ct = default)
    {
        var db = _redis.GetDatabase();
        var key = Key(serverId);

        // Only release if we still own it
        var script = @"
            if redis.call('get', KEYS[1]) == ARGV[1] then
                return redis.call('del', KEYS[1])
            else
                return 0
            end";

        await db.ScriptEvaluateAsync(script, new RedisKey[] { key }, new RedisValue[] { ingressInstanceId });
    }

    public async Task<string?> GetOwnerAsync(
        Guid serverId, CancellationToken ct = default)
    {
        var db = _redis.GetDatabase();
        var value = await db.StringGetAsync(Key(serverId));
        return value.HasValue ? value.ToString() : null;
    }

    public async IAsyncEnumerable<Guid> SubscribeEvictionsAsync(
        string ingressInstanceId,
        [EnumeratorCancellation] CancellationToken ct = default)
    {
        var sub = _redis.GetSubscriber();
        var queue = System.Threading.Channels.Channel.CreateUnbounded<Guid>();
        var redisChannel = RedisChannel.Literal($"sess:evict:{ingressInstanceId}");

        await sub.SubscribeAsync(redisChannel, (_, message) =>
        {
            if (Guid.TryParse((string?)message, out var serverId))
                queue.Writer.TryWrite(serverId);
        });

        try
        {
            await foreach (var serverId in queue.Reader.ReadAllAsync(ct))
                yield return serverId;
        }
        finally
        {
            await sub.UnsubscribeAsync(redisChannel);
        }
    }
}
