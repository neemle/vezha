using FluentAssertions;
using Moq;
using StackExchange.Redis;
using Vezha.Infrastructure.Redis;
using Xunit;

namespace Vezha.UnitTests.Services;

public class ActiveSessionTrackerTests
{
    private readonly Mock<IConnectionMultiplexer> _mockMultiplexer;
    private readonly Mock<IDatabase> _mockDatabase;
    private readonly ActiveSessionTracker _sut;

    public ActiveSessionTrackerTests()
    {
        _mockMultiplexer = new Mock<IConnectionMultiplexer>();
        _mockDatabase = new Mock<IDatabase>();
        _mockMultiplexer
            .Setup(m => m.GetDatabase(It.IsAny<int>(), It.IsAny<object>()))
            .Returns(_mockDatabase.Object);

        _sut = new ActiveSessionTracker(_mockMultiplexer.Object);
    }

    [Fact]
    public async Task TrackStart_CallsSetAdd()
    {
        _mockDatabase
            .Setup(db => db.SetAddAsync(
                It.IsAny<RedisKey>(), It.IsAny<RedisValue>(), It.IsAny<CommandFlags>()))
            .ReturnsAsync(true);

        await _sut.TrackStartAsync("terminal", "session-1");

        _mockDatabase.Verify(db => db.SetAddAsync(
            (RedisKey)"active:terminal:sessions",
            (RedisValue)"session-1",
            CommandFlags.None), Times.Once);
    }

    [Fact]
    public async Task TrackEnd_CallsSetRemove()
    {
        _mockDatabase
            .Setup(db => db.SetRemoveAsync(
                It.IsAny<RedisKey>(), It.IsAny<RedisValue>(), It.IsAny<CommandFlags>()))
            .ReturnsAsync(true);

        await _sut.TrackEndAsync("vnc", "session-2");

        _mockDatabase.Verify(db => db.SetRemoveAsync(
            (RedisKey)"active:vnc:sessions",
            (RedisValue)"session-2",
            CommandFlags.None), Times.Once);
    }

    [Fact]
    public async Task GetActiveCount_ReturnsSetLength()
    {
        _mockDatabase
            .Setup(db => db.SetLengthAsync(
                It.IsAny<RedisKey>(), It.IsAny<CommandFlags>()))
            .ReturnsAsync(5);

        var count = await _sut.GetActiveCountAsync("terminal");

        count.Should().Be(5);
        _mockDatabase.Verify(db => db.SetLengthAsync(
            (RedisKey)"active:terminal:sessions",
            CommandFlags.None), Times.Once);
    }

    [Fact]
    public async Task TrackStart_UsesCorrectKeyPerSessionType()
    {
        _mockDatabase
            .Setup(db => db.SetAddAsync(
                It.IsAny<RedisKey>(), It.IsAny<RedisValue>(), It.IsAny<CommandFlags>()))
            .ReturnsAsync(true);

        await _sut.TrackStartAsync("vnc", "s1");

        _mockDatabase.Verify(db => db.SetAddAsync(
            (RedisKey)"active:vnc:sessions",
            (RedisValue)"s1",
            CommandFlags.None), Times.Once);
    }

    [Fact]
    public async Task TrackEnd_UsesCorrectKeyPerSessionType()
    {
        _mockDatabase
            .Setup(db => db.SetRemoveAsync(
                It.IsAny<RedisKey>(), It.IsAny<RedisValue>(), It.IsAny<CommandFlags>()))
            .ReturnsAsync(true);

        await _sut.TrackEndAsync("terminal", "s2");

        _mockDatabase.Verify(db => db.SetRemoveAsync(
            (RedisKey)"active:terminal:sessions",
            (RedisValue)"s2",
            CommandFlags.None), Times.Once);
    }

    [Fact]
    public async Task GetActiveCount_ReturnsZeroWhenEmpty()
    {
        _mockDatabase
            .Setup(db => db.SetLengthAsync(
                It.IsAny<RedisKey>(), It.IsAny<CommandFlags>()))
            .ReturnsAsync(0);

        var count = await _sut.GetActiveCountAsync("vnc");

        count.Should().Be(0);
    }
}
