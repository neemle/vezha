using FluentAssertions;
using Microsoft.Extensions.Configuration;
using Vezha.Ingress.Services;
using Vezha.Proto.V1;
using Xunit;

namespace Vezha.UnitTests.Services;

public class LiveViewBufferTests
{
    private readonly LiveViewBuffer _sut;

    public LiveViewBufferTests()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["LIVEVIEW_BUFFER_MINUTES"] = "10"
            })
            .Build();

        _sut = new LiveViewBuffer(config, liveViewPublisher: null);
    }

    [Fact]
    public void AddSample_StoresSample()
    {
        // Arrange
        var serverId = Guid.NewGuid();
        var sample = new TelemetrySample
        {
            Seq = 1,
            Timestamp = Google.Protobuf.WellKnownTypes.Timestamp.FromDateTime(DateTime.UtcNow)
        };

        // Act
        _sut.AddSample(serverId, sample);

        // Assert
        var samples = _sut.GetSamples(serverId);
        samples.Should().HaveCount(1);
        samples[0].Seq.Should().Be(1);
    }

    [Fact]
    public void GetSamples_ReturnsStoredSamples()
    {
        // Arrange
        var serverId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        var sample1 = new TelemetrySample
        {
            Seq = 1,
            Timestamp = Google.Protobuf.WellKnownTypes.Timestamp.FromDateTime(now.AddSeconds(-5))
        };
        var sample2 = new TelemetrySample
        {
            Seq = 2,
            Timestamp = Google.Protobuf.WellKnownTypes.Timestamp.FromDateTime(now.AddSeconds(-2))
        };
        var sample3 = new TelemetrySample
        {
            Seq = 3,
            Timestamp = Google.Protobuf.WellKnownTypes.Timestamp.FromDateTime(now)
        };

        // Act
        _sut.AddSample(serverId, sample1);
        _sut.AddSample(serverId, sample2);
        _sut.AddSample(serverId, sample3);

        // Assert - all samples
        var allSamples = _sut.GetSamples(serverId);
        allSamples.Should().HaveCount(3);

        // Assert - filtered by since
        var recentSamples = _sut.GetSamples(serverId, since: now.AddSeconds(-3));
        recentSamples.Should().HaveCount(2);
        recentSamples.Select(s => s.Seq).Should().BeEquivalentTo(new ulong[] { 2, 3 });
    }

    [Fact]
    public void RemoveServer_ClearsBuffer()
    {
        // Arrange
        var serverId = Guid.NewGuid();
        var sample = new TelemetrySample
        {
            Seq = 1,
            Timestamp = Google.Protobuf.WellKnownTypes.Timestamp.FromDateTime(DateTime.UtcNow)
        };
        _sut.AddSample(serverId, sample);
        _sut.GetSamples(serverId).Should().HaveCount(1);

        // Act
        _sut.RemoveServer(serverId);

        // Assert
        var samples = _sut.GetSamples(serverId);
        samples.Should().BeEmpty();
    }

    [Fact]
    public void BufferSize_LimitedByTime()
    {
        // Arrange - use a buffer with a very short window (1 minute)
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["LIVEVIEW_BUFFER_MINUTES"] = "1"
            })
            .Build();
        var buffer = new LiveViewBuffer(config, liveViewPublisher: null);

        var serverId = Guid.NewGuid();

        // Add an old sample (well outside the 1-minute window)
        var oldSample = new TelemetrySample
        {
            Seq = 1,
            Timestamp = Google.Protobuf.WellKnownTypes.Timestamp.FromDateTime(
                DateTime.UtcNow.AddMinutes(-5))
        };
        buffer.AddSample(serverId, oldSample);

        // Add a recent sample - this triggers pruning of old samples
        var recentSample = new TelemetrySample
        {
            Seq = 2,
            Timestamp = Google.Protobuf.WellKnownTypes.Timestamp.FromDateTime(DateTime.UtcNow)
        };
        buffer.AddSample(serverId, recentSample);

        // Assert - the old sample should have been pruned
        var samples = buffer.GetSamples(serverId);
        samples.Should().HaveCount(1);
        samples[0].Seq.Should().Be(2);
    }
}
