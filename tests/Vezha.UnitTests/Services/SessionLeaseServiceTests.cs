using FluentAssertions;
using Moq;
using StackExchange.Redis;
using Vezha.Infrastructure.Redis;
using Xunit;

namespace Vezha.UnitTests.Services;

public class SessionLeaseServiceTests
{
    private readonly Mock<IConnectionMultiplexer> _mockMultiplexer;
    private readonly Mock<IDatabase> _mockDatabase;
    private readonly SessionLeaseService _sut;

    public SessionLeaseServiceTests()
    {
        _mockMultiplexer = new Mock<IConnectionMultiplexer>();
        _mockDatabase = new Mock<IDatabase>();
        _mockMultiplexer
            .Setup(m => m.GetDatabase(It.IsAny<int>(), It.IsAny<object>()))
            .Returns(_mockDatabase.Object);

        _sut = new SessionLeaseService(_mockMultiplexer.Object);
    }

    [Fact]
    public async Task TryAcquire_AlwaysSucceeds()
    {
        // Arrange
        var serverId = Guid.NewGuid();
        var instanceId = "ingress-1";
        var expectedKey = $"sess:owner:{serverId}";

        _mockDatabase
            .Setup(db => db.StringGetAsync(It.IsAny<RedisKey>(), It.IsAny<CommandFlags>()))
            .ReturnsAsync(RedisValue.Null);

        _mockDatabase
            .Setup(db => db.StringSetAsync(
                It.IsAny<RedisKey>(),
                It.IsAny<RedisValue>(),
                It.IsAny<TimeSpan?>(),
                It.IsAny<bool>(),
                It.IsAny<When>(),
                It.IsAny<CommandFlags>()))
            .ReturnsAsync(true);

        // Act
        var result = await _sut.TryAcquireAsync(serverId, instanceId);

        // Assert
        result.Should().BeTrue();

        _mockDatabase.Verify(db => db.StringSetAsync(
            (RedisKey)expectedKey,
            (RedisValue)instanceId,
            TimeSpan.FromSeconds(60),
            It.IsAny<bool>(),
            It.IsAny<When>(),
            It.IsAny<CommandFlags>()), Times.Once);
    }

    [Fact]
    public async Task Renew_FailsForWrongOwner()
    {
        // Arrange
        var serverId = Guid.NewGuid();
        var instanceId = "ingress-1";
        var differentOwner = "ingress-2";

        _mockDatabase
            .Setup(db => db.StringGetAsync(It.IsAny<RedisKey>(), It.IsAny<CommandFlags>()))
            .ReturnsAsync((RedisValue)differentOwner);

        // Act
        var result = await _sut.RenewAsync(serverId, instanceId);

        // Assert
        result.Should().BeFalse();

        _mockDatabase.Verify(db => db.KeyExpireAsync(
            It.IsAny<RedisKey>(),
            It.IsAny<TimeSpan>(),
            It.IsAny<ExpireWhen>(),
            It.IsAny<CommandFlags>()), Times.Never);
    }

    [Fact]
    public async Task Renew_SucceedsForCorrectOwner()
    {
        // Arrange
        var serverId = Guid.NewGuid();
        var instanceId = "ingress-1";
        var expectedKey = $"sess:owner:{serverId}";

        _mockDatabase
            .Setup(db => db.StringGetAsync(It.IsAny<RedisKey>(), It.IsAny<CommandFlags>()))
            .ReturnsAsync((RedisValue)instanceId);

        // StackExchange.Redis v2.7+ resolves KeyExpireAsync(key, timespan) to the 4-param overload
        _mockDatabase
            .Setup(db => db.KeyExpireAsync(
                It.IsAny<RedisKey>(),
                It.IsAny<TimeSpan>(),
                It.IsAny<ExpireWhen>(),
                It.IsAny<CommandFlags>()))
            .ReturnsAsync(true);

        // Act
        var result = await _sut.RenewAsync(serverId, instanceId);

        // Assert
        result.Should().BeTrue();

        _mockDatabase.Verify(db => db.KeyExpireAsync(
            (RedisKey)expectedKey,
            TimeSpan.FromSeconds(60),
            It.IsAny<ExpireWhen>(),
            It.IsAny<CommandFlags>()), Times.Once);
    }

    [Fact]
    public async Task Release_UsesLuaScript()
    {
        // Arrange
        var serverId = Guid.NewGuid();
        var instanceId = "ingress-1";

        _mockDatabase
            .Setup(db => db.ScriptEvaluateAsync(
                It.IsAny<string>(),
                It.IsAny<RedisKey[]?>(),
                It.IsAny<RedisValue[]?>(),
                It.IsAny<CommandFlags>()))
            .ReturnsAsync(RedisResult.Create((RedisValue)1));

        // Act
        await _sut.ReleaseAsync(serverId, instanceId);

        // Assert
        _mockDatabase.Verify(db => db.ScriptEvaluateAsync(
            It.Is<string>(s => s.Contains("redis.call('get', KEYS[1])")),
            It.Is<RedisKey[]>(keys => keys.Length == 1 && keys[0] == $"sess:owner:{serverId}"),
            It.Is<RedisValue[]>(vals => vals.Length == 1 && vals[0] == instanceId),
            It.IsAny<CommandFlags>()), Times.Once);
    }

    [Fact]
    public async Task GetOwner_ReturnsNullIfExpired()
    {
        // Arrange
        var serverId = Guid.NewGuid();

        _mockDatabase
            .Setup(db => db.StringGetAsync(It.IsAny<RedisKey>(), It.IsAny<CommandFlags>()))
            .ReturnsAsync(RedisValue.Null);

        // Act
        var result = await _sut.GetOwnerAsync(serverId);

        // Assert
        result.Should().BeNull();
    }
}
