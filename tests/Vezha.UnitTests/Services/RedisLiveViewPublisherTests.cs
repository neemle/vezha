using Moq;
using StackExchange.Redis;
using Vezha.Infrastructure.Redis;
using Xunit;

namespace Vezha.UnitTests.Services;

public class RedisLiveViewPublisherTests
{
    [Fact]
    public async Task PublishSample_PublishesToRedisChannel()
    {
        var serverId = Guid.NewGuid();
        var expectedChannel = RedisChannel.Literal($"live:{serverId}");
        var sampleBytes = new byte[] { 1, 2, 3, 4 };

        var mockSubscriber = new Mock<ISubscriber>();
        mockSubscriber
            .Setup(s => s.PublishAsync(expectedChannel, It.IsAny<RedisValue>(), It.IsAny<CommandFlags>()))
            .ReturnsAsync(1);

        var mockDb = new Mock<IDatabase>();
        mockDb.Setup(d => d.StringSetAsync(
            It.IsAny<RedisKey>(), It.IsAny<RedisValue>(),
            It.IsAny<TimeSpan?>(), It.IsAny<bool>(),
            It.IsAny<When>(), It.IsAny<CommandFlags>()))
            .ReturnsAsync(true);

        var mockRedis = new Mock<IConnectionMultiplexer>();
        mockRedis.Setup(r => r.GetSubscriber(It.IsAny<object>())).Returns(mockSubscriber.Object);
        mockRedis.Setup(r => r.GetDatabase(It.IsAny<int>(), It.IsAny<object>())).Returns(mockDb.Object);

        var publisher = new RedisLiveViewPublisher(mockRedis.Object);

        await publisher.PublishSampleAsync(serverId, sampleBytes);

        mockSubscriber.Verify(
            s => s.PublishAsync(
                expectedChannel,
                It.Is<RedisValue>(v => ((byte[])v!).SequenceEqual(sampleBytes)),
                It.IsAny<CommandFlags>()),
            Times.Once);

        mockDb.Verify(
            d => d.StringSetAsync(
                (RedisKey)$"live:latest:{serverId}",
                It.Is<RedisValue>(v => ((byte[])v!).SequenceEqual(sampleBytes)),
                It.IsAny<TimeSpan?>(), It.IsAny<bool>(),
                It.IsAny<When>(), It.IsAny<CommandFlags>()),
            Times.Once);
    }

    [Fact]
    public async Task GetLatestSample_ReturnsCachedBytes()
    {
        var serverId = Guid.NewGuid();
        var sampleBytes = new byte[] { 5, 6, 7 };

        var mockDb = new Mock<IDatabase>();
        mockDb.Setup(d => d.StringGetAsync(
            (RedisKey)$"live:latest:{serverId}", It.IsAny<CommandFlags>()))
            .ReturnsAsync((RedisValue)sampleBytes);

        var mockRedis = new Mock<IConnectionMultiplexer>();
        mockRedis.Setup(r => r.GetDatabase(It.IsAny<int>(), It.IsAny<object>())).Returns(mockDb.Object);

        var publisher = new RedisLiveViewPublisher(mockRedis.Object);

        var result = await publisher.GetLatestSampleAsync(serverId);

        Assert.NotNull(result);
        Assert.Equal(sampleBytes, result);
    }

    [Fact]
    public async Task GetLatestSample_ReturnsNullWhenNoCache()
    {
        var serverId = Guid.NewGuid();

        var mockDb = new Mock<IDatabase>();
        mockDb.Setup(d => d.StringGetAsync(
            (RedisKey)$"live:latest:{serverId}", It.IsAny<CommandFlags>()))
            .ReturnsAsync(RedisValue.Null);

        var mockRedis = new Mock<IConnectionMultiplexer>();
        mockRedis.Setup(r => r.GetDatabase(It.IsAny<int>(), It.IsAny<object>())).Returns(mockDb.Object);

        var publisher = new RedisLiveViewPublisher(mockRedis.Object);

        var result = await publisher.GetLatestSampleAsync(serverId);

        Assert.Null(result);
    }

    [Fact]
    public async Task SubscribeAsync_YieldsSamples()
    {
        var serverId = Guid.NewGuid();
        var expectedChannel = RedisChannel.Literal($"live:{serverId}");
        var testData = new byte[] { 10, 20, 30 };

        Action<RedisChannel, RedisValue>? capturedHandler = null;

        var mockSubscriber = new Mock<ISubscriber>();
        mockSubscriber
            .Setup(s => s.SubscribeAsync(expectedChannel, It.IsAny<Action<RedisChannel, RedisValue>>(), It.IsAny<CommandFlags>()))
            .Callback<RedisChannel, Action<RedisChannel, RedisValue>, CommandFlags>((ch, handler, flags) =>
            {
                capturedHandler = handler;
            })
            .Returns(Task.CompletedTask);

        mockSubscriber
            .Setup(s => s.UnsubscribeAsync(expectedChannel, It.IsAny<Action<RedisChannel, RedisValue>>(), It.IsAny<CommandFlags>()))
            .Returns(Task.CompletedTask);

        var mockRedis = new Mock<IConnectionMultiplexer>();
        mockRedis.Setup(r => r.GetSubscriber(It.IsAny<object>())).Returns(mockSubscriber.Object);

        var publisher = new RedisLiveViewPublisher(mockRedis.Object);

        using var cts = new CancellationTokenSource();
        var results = new List<byte[]>();

        // Start consuming in background
        var consumeTask = Task.Run(async () =>
        {
            try
            {
                await foreach (var item in publisher.SubscribeAsync(serverId, cts.Token))
                {
                    results.Add(item);
                    // Cancel after getting one item
                    cts.Cancel();
                }
            }
            catch (OperationCanceledException)
            {
                // Expected - ReadAllAsync throws when cancelled
            }
        });

        // Wait briefly for the subscription to be set up
        await Task.Delay(100);

        // Simulate a message arriving via the handler
        Assert.NotNull(capturedHandler);
        capturedHandler!(expectedChannel, testData);

        // Wait for consumption to complete
        await consumeTask;

        Assert.Single(results);
        Assert.Equal(testData, results[0]);
    }

    [Fact]
    public async Task CancellationStops_UnsubscribesFromChannel()
    {
        var serverId = Guid.NewGuid();
        var expectedChannel = RedisChannel.Literal($"live:{serverId}");

        var mockSubscriber = new Mock<ISubscriber>();
        mockSubscriber
            .Setup(s => s.SubscribeAsync(expectedChannel, It.IsAny<Action<RedisChannel, RedisValue>>(), It.IsAny<CommandFlags>()))
            .Returns(Task.CompletedTask);
        mockSubscriber
            .Setup(s => s.UnsubscribeAsync(expectedChannel, It.IsAny<Action<RedisChannel, RedisValue>>(), It.IsAny<CommandFlags>()))
            .Returns(Task.CompletedTask);

        var mockRedis = new Mock<IConnectionMultiplexer>();
        mockRedis.Setup(r => r.GetSubscriber(It.IsAny<object>())).Returns(mockSubscriber.Object);

        var publisher = new RedisLiveViewPublisher(mockRedis.Object);

        using var cts = new CancellationTokenSource();
        cts.Cancel(); // Cancel immediately

        try
        {
            await foreach (var _ in publisher.SubscribeAsync(serverId, cts.Token))
            {
                // Should not yield anything
                Assert.Fail("Should not yield when cancelled");
            }
        }
        catch (OperationCanceledException)
        {
            // Expected - ReadAllAsync throws TaskCanceledException when token is already cancelled
        }

        mockSubscriber.Verify(
            s => s.UnsubscribeAsync(expectedChannel, It.IsAny<Action<RedisChannel, RedisValue>>(), It.IsAny<CommandFlags>()),
            Times.Once);
    }
}
