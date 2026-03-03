using System.Threading.Channels;
using StackExchange.Redis;
using Vezha.Domain.Interfaces;

namespace Vezha.Infrastructure.Redis;

public class RedisCommandResultStore : ICommandResultStore
{
    private readonly IConnectionMultiplexer _redis;
    private static readonly TimeSpan KeyTtl = TimeSpan.FromSeconds(120);

    public RedisCommandResultStore(IConnectionMultiplexer redis)
    {
        _redis = redis;
    }

    private static string KeyFor(string commandId) => $"cmdresult:{commandId}";
    private static RedisChannel NotifyChannel(string commandId) =>
        RedisChannel.Literal($"cmdresult:notify:{commandId}");

    public async Task StoreAsync(string commandId, byte[] serializedResult, CancellationToken ct = default)
    {
        var db = _redis.GetDatabase();
        await db.StringSetAsync(KeyFor(commandId), serializedResult, KeyTtl);

        var subscriber = _redis.GetSubscriber();
        await subscriber.PublishAsync(NotifyChannel(commandId), commandId);
    }

    public async Task<byte[]?> GetAsync(string commandId, CancellationToken ct = default)
    {
        var db = _redis.GetDatabase();
        var value = await db.StringGetAsync(KeyFor(commandId));
        return value.HasValue ? (byte[])value! : null;
    }

    public async Task<byte[]?> WaitAsync(string commandId, TimeSpan timeout, CancellationToken ct = default)
    {
        var existing = await GetAsync(commandId, ct);
        if (existing is not null) return existing;

        var subscriber = _redis.GetSubscriber();
        var channel = Channel.CreateBounded<string>(1);

        await subscriber.SubscribeAsync(NotifyChannel(commandId), (_, _) =>
        {
            channel.Writer.TryWrite(commandId);
        });

        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeout);

            var pollInterval = TimeSpan.FromMilliseconds(500);
            while (!cts.Token.IsCancellationRequested)
            {
                if (channel.Reader.TryRead(out _))
                    return await GetAsync(commandId, ct);

                var result = await GetAsync(commandId, ct);
                if (result is not null) return result;

                try
                {
                    await Task.Delay(pollInterval, cts.Token);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
            }

            return await GetAsync(commandId, ct);
        }
        finally
        {
            await subscriber.UnsubscribeAsync(NotifyChannel(commandId));
        }
    }
}
