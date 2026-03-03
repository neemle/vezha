using FluentAssertions;
using Microsoft.Extensions.Configuration;
using Moq;
using StackExchange.Redis;
using Vezha.Infrastructure.Redis;
using Xunit;

namespace Vezha.UnitTests.Services;

public class RedisAlertWindowServiceTests
{
    private readonly Mock<IConnectionMultiplexer> _mockMultiplexer;
    private readonly Mock<IDatabase> _mockDatabase;
    private readonly AlertWindowService _sut;
    private readonly int _defaultWindowSeconds = 10;

    public RedisAlertWindowServiceTests()
    {
        _mockMultiplexer = new Mock<IConnectionMultiplexer>();
        _mockDatabase = new Mock<IDatabase>();
        _mockMultiplexer
            .Setup(m => m.GetDatabase(It.IsAny<int>(), It.IsAny<object>()))
            .Returns(_mockDatabase.Object);

        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["DEFAULT_METRIC_WINDOW_SECONDS"] = _defaultWindowSeconds.ToString()
            })
            .Build();

        _sut = new AlertWindowService(_mockMultiplexer.Object, config);
    }

    [Fact]
    public async Task GetWindow_ReturnsNull_WhenNotExists()
    {
        // Arrange
        var clusterId = Guid.NewGuid();
        var serverId = Guid.NewGuid();
        var metricKey = "cpu.usage";
        var dimHash = "abc123";

        _mockDatabase
            .Setup(db => db.HashGetAllAsync(It.IsAny<RedisKey>(), It.IsAny<CommandFlags>()))
            .ReturnsAsync(Array.Empty<HashEntry>());

        // Act
        var result = await _sut.GetWindowAsync(clusterId, serverId, metricKey, dimHash);

        // Assert
        result.Should().BeNull();
    }

    [Fact]
    public async Task SetWindow_StoresCorrectHashEntries()
    {
        // Arrange
        var clusterId = Guid.NewGuid();
        var serverId = Guid.NewGuid();
        var metricKey = "cpu.usage";
        var dimHash = "abc123";
        var expectedKey = $"win:{clusterId}:{serverId}:{metricKey}:{dimHash}";

        var state = new Vezha.Domain.Interfaces.WindowState(
            Sum: 150.5,
            Count: 10,
            WindowSize: 10,
            Idx: 0,
            LastSessionId: "session-1",
            LastSeq: 42,
            Ring: Array.Empty<double>()
        );

        _mockDatabase
            .Setup(db => db.HashSetAsync(
                It.IsAny<RedisKey>(),
                It.IsAny<HashEntry[]>(),
                It.IsAny<CommandFlags>()))
            .Returns(Task.CompletedTask);

        // StackExchange.Redis v2.7+ resolves KeyExpireAsync(key, timespan) to the 4-param overload
        _mockDatabase
            .Setup(db => db.KeyExpireAsync(
                It.IsAny<RedisKey>(),
                It.IsAny<TimeSpan>(),
                It.IsAny<ExpireWhen>(),
                It.IsAny<CommandFlags>()))
            .ReturnsAsync(true);

        // Act
        await _sut.SetWindowAsync(clusterId, serverId, metricKey, dimHash, state);

        // Assert
        _mockDatabase.Verify(db => db.HashSetAsync(
            (RedisKey)expectedKey,
            It.Is<HashEntry[]>(entries =>
                entries.Length == 7 &&
                entries.Any(e => e.Name == "sum") &&
                entries.Any(e => e.Name == "count" && e.Value == "10") &&
                entries.Any(e => e.Name == "w" && e.Value == "10") &&
                entries.Any(e => e.Name == "idx" && e.Value == "0") &&
                entries.Any(e => e.Name == "last_session_id" && e.Value == "session-1") &&
                entries.Any(e => e.Name == "last_seq" && e.Value == "42") &&
                entries.Any(e => e.Name == "ring")),
            It.IsAny<CommandFlags>()), Times.Once);

        _mockDatabase.Verify(db => db.KeyExpireAsync(
            (RedisKey)expectedKey,
            TimeSpan.FromMinutes(10),
            It.IsAny<ExpireWhen>(),
            It.IsAny<CommandFlags>()), Times.Once);
    }

    [Fact]
    public async Task ResetWindow_DeletesKey()
    {
        // Arrange
        var clusterId = Guid.NewGuid();
        var serverId = Guid.NewGuid();
        var metricKey = "cpu.usage";
        var dimHash = "abc123";
        var expectedKey = $"win:{clusterId}:{serverId}:{metricKey}:{dimHash}";

        _mockDatabase
            .Setup(db => db.KeyDeleteAsync(It.IsAny<RedisKey>(), It.IsAny<CommandFlags>()))
            .ReturnsAsync(true);

        // Act
        await _sut.ResetWindowAsync(clusterId, serverId, metricKey, dimHash);

        // Assert
        _mockDatabase.Verify(db => db.KeyDeleteAsync(
            (RedisKey)expectedKey,
            It.IsAny<CommandFlags>()), Times.Once);
    }

    [Fact]
    public async Task GetMetricWindowSeconds_ReturnsDefault_WhenNotConfigured()
    {
        // Arrange
        var clusterId = Guid.NewGuid();
        var metricKey = "cpu.usage";

        _mockDatabase
            .Setup(db => db.HashGetAsync(
                It.IsAny<RedisKey>(),
                It.IsAny<RedisValue>(),
                It.IsAny<CommandFlags>()))
            .ReturnsAsync(RedisValue.Null);

        // Act
        var result = await _sut.GetMetricWindowSecondsAsync(clusterId, metricKey);

        // Assert
        result.Should().Be(_defaultWindowSeconds);
    }
}
