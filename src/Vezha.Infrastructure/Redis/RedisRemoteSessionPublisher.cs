using System.Runtime.CompilerServices;
using System.Threading.Channels;
using StackExchange.Redis;
using Vezha.Domain.Interfaces;

namespace Vezha.Infrastructure.Redis;

public class RedisRemoteSessionPublisher : IRemoteSessionPublisher
{
    private readonly IConnectionMultiplexer _redis;

    public RedisRemoteSessionPublisher(IConnectionMultiplexer redis)
    {
        _redis = redis;
    }

    private static RedisChannel ToClientChannel(Guid serverId, string sessionId, string sessionType) =>
        RedisChannel.Literal($"remote:toclient:{serverId}:{sessionId}:{sessionType}");

    private static RedisChannel ToAgentChannel(Guid serverId, string sessionId, string sessionType) =>
        RedisChannel.Literal($"remote:toagent:{serverId}:{sessionId}:{sessionType}");

    public async Task PublishToClientAsync(Guid serverId, string sessionId, string sessionType, byte[] data, CancellationToken ct)
    {
        var subscriber = _redis.GetSubscriber();
        await subscriber.PublishAsync(ToClientChannel(serverId, sessionId, sessionType), data);
    }

    public async IAsyncEnumerable<byte[]> SubscribeToClientAsync(Guid serverId, string sessionId, string sessionType, [EnumeratorCancellation] CancellationToken ct)
    {
        var subscriber = _redis.GetSubscriber();
        var channel = Channel.CreateUnbounded<byte[]>();
        var redisChannel = ToClientChannel(serverId, sessionId, sessionType);

        await subscriber.SubscribeAsync(redisChannel, (_, value) =>
        {
            if (value.HasValue)
                channel.Writer.TryWrite((byte[])value!);
        });

        try
        {
            await foreach (var item in channel.Reader.ReadAllAsync(ct))
            {
                yield return item;
            }
        }
        finally
        {
            await subscriber.UnsubscribeAsync(redisChannel);
        }
    }

    public async Task PublishToAgentAsync(Guid serverId, string sessionId, string sessionType, byte[] data, CancellationToken ct)
    {
        var subscriber = _redis.GetSubscriber();
        await subscriber.PublishAsync(ToAgentChannel(serverId, sessionId, sessionType), data);
    }

    public async IAsyncEnumerable<byte[]> SubscribeToAgentAsync(Guid serverId, string sessionId, string sessionType, [EnumeratorCancellation] CancellationToken ct)
    {
        var subscriber = _redis.GetSubscriber();
        var channel = Channel.CreateUnbounded<byte[]>();
        var redisChannel = ToAgentChannel(serverId, sessionId, sessionType);

        await subscriber.SubscribeAsync(redisChannel, (_, value) =>
        {
            if (value.HasValue)
                channel.Writer.TryWrite((byte[])value!);
        });

        try
        {
            await foreach (var item in channel.Reader.ReadAllAsync(ct))
            {
                yield return item;
            }
        }
        finally
        {
            await subscriber.UnsubscribeAsync(redisChannel);
        }
    }
}
