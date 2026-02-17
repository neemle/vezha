using System.Runtime.CompilerServices;
using System.Threading.Channels;
using StackExchange.Redis;
using Vezha.Domain.Interfaces;

namespace Vezha.Infrastructure.Redis;

public class RedisLiveViewPublisher : ILiveViewPublisher
{
    private readonly IConnectionMultiplexer _redis;

    public RedisLiveViewPublisher(IConnectionMultiplexer redis)
    {
        _redis = redis;
    }

    private static RedisChannel Channel(Guid serverId) => RedisChannel.Literal($"live:{serverId}");

    public async Task PublishSampleAsync(Guid serverId, byte[] serializedSample, CancellationToken ct = default)
    {
        var subscriber = _redis.GetSubscriber();
        await subscriber.PublishAsync(Channel(serverId), serializedSample);
    }

    public async IAsyncEnumerable<byte[]> SubscribeAsync(Guid serverId, [EnumeratorCancellation] CancellationToken ct = default)
    {
        var subscriber = _redis.GetSubscriber();
        var channel = System.Threading.Channels.Channel.CreateUnbounded<byte[]>();

        await subscriber.SubscribeAsync(Channel(serverId), (_, value) =>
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
            await subscriber.UnsubscribeAsync(Channel(serverId));
        }
    }
}
