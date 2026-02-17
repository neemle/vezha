using System.Runtime.CompilerServices;
using System.Threading.Channels;
using StackExchange.Redis;
using Vezha.Domain.Interfaces;

namespace Vezha.Infrastructure.Redis;

public class RedisCommandPublisher : ICommandPublisher
{
    private readonly IConnectionMultiplexer _redis;

    public RedisCommandPublisher(IConnectionMultiplexer redis)
    {
        _redis = redis;
    }

    private static RedisChannel Channel(Guid serverId) => RedisChannel.Literal($"cmd:{serverId}");

    public async Task PublishCommandAsync(Guid serverId, byte[] serializedCommand, CancellationToken ct)
    {
        var subscriber = _redis.GetSubscriber();
        await subscriber.PublishAsync(Channel(serverId), serializedCommand);
    }

    public async IAsyncEnumerable<byte[]> SubscribeCommandsAsync(Guid serverId, [EnumeratorCancellation] CancellationToken ct)
    {
        var subscriber = _redis.GetSubscriber();
        var channel = System.Threading.Channels.Channel.CreateUnbounded<byte[]>();
        var redisChannel = Channel(serverId);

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
