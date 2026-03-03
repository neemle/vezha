using System.Text;
using System.Threading.Channels;
using Moq;
using StackExchange.Redis;
using Vezha.Infrastructure.Redis;
using Xunit;

namespace Vezha.UnitTests.Services;

public class RedisCommandResultStoreTests
{
    private readonly Mock<IConnectionMultiplexer> _redisMock;
    private readonly Mock<IDatabase> _dbMock;
    private readonly Mock<ISubscriber> _subMock;
    private readonly RedisCommandResultStore _store;

    public RedisCommandResultStoreTests()
    {
        _redisMock = new Mock<IConnectionMultiplexer>();
        _dbMock = new Mock<IDatabase>();
        _subMock = new Mock<ISubscriber>();
        _redisMock.Setup(r => r.GetDatabase(It.IsAny<int>(), It.IsAny<object>())).Returns(_dbMock.Object);
        _redisMock.Setup(r => r.GetSubscriber(It.IsAny<object>())).Returns(_subMock.Object);
        _store = new RedisCommandResultStore(_redisMock.Object);
    }

    [Fact]
    public async Task StoreAsync_SetsKeyAndPublishes()
    {
        var commandId = "cmd-123";
        var data = Encoding.UTF8.GetBytes("result");

        await _store.StoreAsync(commandId, data);

        _dbMock.Verify(
            d => d.StringSetAsync(
                It.Is<RedisKey>(k => k.ToString() == $"cmdresult:{commandId}"),
                It.IsAny<RedisValue>(),
                It.IsAny<TimeSpan?>(),
                It.IsAny<bool>(),
                It.IsAny<When>(),
                It.IsAny<CommandFlags>()),
            Times.Once);

        _subMock.Verify(
            s => s.PublishAsync(
                It.Is<RedisChannel>(c => c.ToString() == $"cmdresult:notify:{commandId}"),
                It.IsAny<RedisValue>(),
                It.IsAny<CommandFlags>()),
            Times.Once);
    }

    [Fact]
    public async Task GetAsync_ReturnsStoredResult()
    {
        var commandId = "cmd-456";
        var data = Encoding.UTF8.GetBytes("result-data");
        _dbMock.Setup(d => d.StringGetAsync(
                It.Is<RedisKey>(k => k.ToString() == $"cmdresult:{commandId}"),
                It.IsAny<CommandFlags>()))
            .ReturnsAsync(new RedisValue(Convert.ToBase64String(data)));

        // RedisValue from byte[] returns the bytes back
        _dbMock.Setup(d => d.StringGetAsync(
                It.Is<RedisKey>(k => k.ToString() == $"cmdresult:{commandId}"),
                It.IsAny<CommandFlags>()))
            .ReturnsAsync((RedisValue)data);

        var result = await _store.GetAsync(commandId);

        Assert.NotNull(result);
        Assert.Equal(data, result);
    }

    [Fact]
    public async Task GetAsync_NotFound_ReturnsNull()
    {
        var commandId = "cmd-missing";
        _dbMock.Setup(d => d.StringGetAsync(
                It.Is<RedisKey>(k => k.ToString() == $"cmdresult:{commandId}"),
                It.IsAny<CommandFlags>()))
            .ReturnsAsync(RedisValue.Null);

        var result = await _store.GetAsync(commandId);

        Assert.Null(result);
    }

    [Fact]
    public async Task WaitAsync_ReturnsImmediatelyWhenResultExists()
    {
        var commandId = "cmd-immediate";
        var data = Encoding.UTF8.GetBytes("immediate-result");
        _dbMock.Setup(d => d.StringGetAsync(
                It.Is<RedisKey>(k => k.ToString() == $"cmdresult:{commandId}"),
                It.IsAny<CommandFlags>()))
            .ReturnsAsync((RedisValue)data);

        var result = await _store.WaitAsync(commandId, TimeSpan.FromSeconds(5));

        Assert.NotNull(result);
        Assert.Equal(data, result);
    }

    [Fact]
    public async Task WaitAsync_Timeout_ReturnsNull()
    {
        var commandId = "cmd-timeout";
        _dbMock.Setup(d => d.StringGetAsync(
                It.Is<RedisKey>(k => k.ToString() == $"cmdresult:{commandId}"),
                It.IsAny<CommandFlags>()))
            .ReturnsAsync(RedisValue.Null);

        var result = await _store.WaitAsync(commandId, TimeSpan.FromMilliseconds(100));

        Assert.Null(result);
    }
}
