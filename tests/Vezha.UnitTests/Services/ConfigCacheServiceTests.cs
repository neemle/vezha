using FluentAssertions;
using Moq;
using StackExchange.Redis;
using Vezha.Infrastructure.Redis;
using Xunit;

namespace Vezha.UnitTests.Services;

public class ConfigCacheServiceTests
{
    private readonly Mock<IConnectionMultiplexer> _mockMultiplexer;
    private readonly Mock<IDatabase> _mockDatabase;
    private readonly ConfigCacheService _sut;

    private record TestDto(string Name, int Value);

    public ConfigCacheServiceTests()
    {
        _mockMultiplexer = new Mock<IConnectionMultiplexer>();
        _mockDatabase = new Mock<IDatabase>();
        _mockMultiplexer
            .Setup(m => m.GetDatabase(It.IsAny<int>(), It.IsAny<object>()))
            .Returns(_mockDatabase.Object);

        _sut = new ConfigCacheService(_mockMultiplexer.Object);
    }

    [Fact]
    public async Task GetSet_StringRoundTrip()
    {
        // Arrange
        var key = "test-key";
        var value = "test-value";
        var prefixedKey = $"config:{key}";

        _mockDatabase
            .Setup(db => db.StringSetAsync(
                It.IsAny<RedisKey>(),
                It.IsAny<RedisValue>(),
                It.IsAny<TimeSpan?>(),
                It.IsAny<bool>(),
                It.IsAny<When>(),
                It.IsAny<CommandFlags>()))
            .ReturnsAsync(true);

        _mockDatabase
            .Setup(db => db.StringGetAsync((RedisKey)prefixedKey, It.IsAny<CommandFlags>()))
            .ReturnsAsync((RedisValue)value);

        // Act
        await _sut.SetAsync(key, value);
        var result = await _sut.GetAsync(key);

        // Assert
        result.Should().Be(value);

        _mockDatabase.Verify(db => db.StringSetAsync(
            (RedisKey)prefixedKey,
            (RedisValue)value,
            null,
            It.IsAny<bool>(),
            It.IsAny<When>(),
            It.IsAny<CommandFlags>()), Times.Once);
    }

    [Fact]
    public async Task GetSet_JsonRoundTrip()
    {
        // Arrange
        var key = "json-key";
        var dto = new TestDto("Alice", 42);
        var prefixedKey = $"config:{key}";

        // Capture the serialized JSON that SetJsonAsync writes
        string? capturedJson = null;

        _mockDatabase
            .Setup(db => db.StringSetAsync(
                It.IsAny<RedisKey>(),
                It.IsAny<RedisValue>(),
                It.IsAny<TimeSpan?>(),
                It.IsAny<bool>(),
                It.IsAny<When>(),
                It.IsAny<CommandFlags>()))
            .Callback<RedisKey, RedisValue, TimeSpan?, bool, When, CommandFlags>(
                (k, v, ttl, keepTtl, when, flags) => capturedJson = v.ToString())
            .ReturnsAsync(true);

        // Act - Set
        await _sut.SetJsonAsync(key, dto);

        // Setup Get to return the captured JSON
        _mockDatabase
            .Setup(db => db.StringGetAsync((RedisKey)prefixedKey, It.IsAny<CommandFlags>()))
            .ReturnsAsync((RedisValue)capturedJson!);

        // Act - Get
        var result = await _sut.GetJsonAsync<TestDto>(key);

        // Assert
        result.Should().NotBeNull();
        result!.Name.Should().Be("Alice");
        result.Value.Should().Be(42);
    }

    [Fact]
    public async Task Remove_DeletesKey()
    {
        // Arrange
        var key = "remove-key";
        var prefixedKey = $"config:{key}";

        _mockDatabase
            .Setup(db => db.KeyDeleteAsync(It.IsAny<RedisKey>(), It.IsAny<CommandFlags>()))
            .ReturnsAsync(true);

        // Act
        await _sut.RemoveAsync(key);

        // Assert
        _mockDatabase.Verify(db => db.KeyDeleteAsync(
            (RedisKey)prefixedKey,
            It.IsAny<CommandFlags>()), Times.Once);
    }

    [Fact]
    public async Task Get_ReturnsNull_WhenNotExists()
    {
        // Arrange
        var key = "nonexistent";

        _mockDatabase
            .Setup(db => db.StringGetAsync(It.IsAny<RedisKey>(), It.IsAny<CommandFlags>()))
            .ReturnsAsync(RedisValue.Null);

        // Act
        var result = await _sut.GetAsync(key);

        // Assert
        result.Should().BeNull();
    }
}
