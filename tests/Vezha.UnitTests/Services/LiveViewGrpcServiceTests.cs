using System.Runtime.CompilerServices;
using Google.Protobuf.WellKnownTypes;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Moq;
using Vezha.Domain.Interfaces;
using Vezha.LiveView.GrpcServices;
using Vezha.Proto.V1;
using Vezha.UnitTests.Helpers;
using Xunit;

namespace Vezha.UnitTests.Services;

public class LiveViewGrpcServiceTests
{
    private readonly Mock<ISessionLeaseService> _mockSessionLease;
    private readonly Mock<ILiveViewPublisher> _mockLiveViewPublisher;
    private readonly LiveViewGrpcService _service;

    public LiveViewGrpcServiceTests()
    {
        _mockSessionLease = new Mock<ISessionLeaseService>();
        _mockLiveViewPublisher = new Mock<ILiveViewPublisher>();

        var (scopeFactory, _) = TestDbContextHelper.CreateScopeFactory();

        _service = new LiveViewGrpcService(
            _mockSessionLease.Object,
            _mockLiveViewPublisher.Object,
            scopeFactory.Object,
            Mock.Of<ILogger<LiveViewGrpcService>>());
    }

    [Fact]
    public async Task ServerOnline_SendsOnlineStatus()
    {
        var serverId = Guid.NewGuid();
        _mockSessionLease
            .Setup(s => s.GetOwnerAsync(serverId, It.IsAny<CancellationToken>()))
            .ReturnsAsync("ingress-instance-1");

        using var cts = new CancellationTokenSource();

        // The subscribe returns an async enumerable that immediately cancels
        _mockLiveViewPublisher
            .Setup(p => p.SubscribeAsync(serverId, It.IsAny<CancellationToken>()))
            .Returns(CancelImmediatelyEnumerable(cts));

        var request = new LiveViewRequest { ServerId = serverId.ToString() };
        var writer = new CaptureServerStreamWriter<LiveViewResponse>();
        var ctx = GrpcTestHelpers.CreateMockServerCallContext(cts.Token);

        await _service.Subscribe(request, writer, ctx);

        Assert.True(writer.Written.Count >= 1);
        var firstResponse = writer.Written[0];
        Assert.NotNull(firstResponse.Status);
        Assert.True(firstResponse.Status.ServerOnline);
        Assert.Equal("ingress-instance-1", firstResponse.Status.IngressInstanceId);
    }

    [Fact]
    public async Task ServerOffline_SendsOfflineStatus()
    {
        var serverId = Guid.NewGuid();
        _mockSessionLease
            .Setup(s => s.GetOwnerAsync(serverId, It.IsAny<CancellationToken>()))
            .ReturnsAsync((string?)null);

        using var cts = new CancellationTokenSource();

        _mockLiveViewPublisher
            .Setup(p => p.SubscribeAsync(serverId, It.IsAny<CancellationToken>()))
            .Returns(CancelImmediatelyEnumerable(cts));

        var request = new LiveViewRequest { ServerId = serverId.ToString() };
        var writer = new CaptureServerStreamWriter<LiveViewResponse>();
        var ctx = GrpcTestHelpers.CreateMockServerCallContext(cts.Token);

        await _service.Subscribe(request, writer, ctx);

        Assert.True(writer.Written.Count >= 1);
        var firstResponse = writer.Written[0];
        Assert.NotNull(firstResponse.Status);
        Assert.False(firstResponse.Status.ServerOnline);
        Assert.Equal("", firstResponse.Status.IngressInstanceId);
    }

    [Fact]
    public async Task StreamsTelemetry_FromPublisher()
    {
        var serverId = Guid.NewGuid();
        _mockSessionLease
            .Setup(s => s.GetOwnerAsync(serverId, It.IsAny<CancellationToken>()))
            .ReturnsAsync("ingress-1");

        // Create a telemetry sample and serialize it
        var sample = new TelemetrySample
        {
            ServerId = serverId.ToString(),
            SessionId = "sess-1",
            Seq = 1,
            Timestamp = Timestamp.FromDateTime(DateTime.UtcNow)
        };
        var sampleBytes = Google.Protobuf.MessageExtensions.ToByteArray(sample);

        using var cts = new CancellationTokenSource();

        _mockLiveViewPublisher
            .Setup(p => p.SubscribeAsync(serverId, It.IsAny<CancellationToken>()))
            .Returns(YieldThenCancelEnumerable(sampleBytes, cts));

        var request = new LiveViewRequest { ServerId = serverId.ToString() };
        var writer = new CaptureServerStreamWriter<LiveViewResponse>();
        var ctx = GrpcTestHelpers.CreateMockServerCallContext(cts.Token);

        await _service.Subscribe(request, writer, ctx);

        // Should have initial status + at least 1 telemetry
        Assert.True(writer.Written.Count >= 2);
        var telemetryResponse = writer.Written.FirstOrDefault(w => w.PayloadCase == LiveViewResponse.PayloadOneofCase.Telemetry);
        Assert.NotNull(telemetryResponse);
        Assert.Equal(serverId.ToString(), telemetryResponse.Telemetry.ServerId);
    }

    [Fact]
    public async Task CancellationStops_Cleanly()
    {
        var serverId = Guid.NewGuid();
        _mockSessionLease
            .Setup(s => s.GetOwnerAsync(serverId, It.IsAny<CancellationToken>()))
            .ReturnsAsync("ingress-1");

        using var cts = new CancellationTokenSource();
        cts.Cancel(); // Cancel immediately

        _mockLiveViewPublisher
            .Setup(p => p.SubscribeAsync(serverId, It.IsAny<CancellationToken>()))
            .Returns(EmptyEnumerable());

        var request = new LiveViewRequest { ServerId = serverId.ToString() };
        var writer = new CaptureServerStreamWriter<LiveViewResponse>();
        var ctx = GrpcTestHelpers.CreateMockServerCallContext(cts.Token);

        // Pre-cancelled token causes OperationCanceledException during
        // the DB query in ResolveIngestModeAsync, which is expected
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => _service.Subscribe(request, writer, ctx));
    }

    /// <summary>
    /// Returns an async enumerable that cancels the CTS immediately and yields nothing.
    /// </summary>
    private static async IAsyncEnumerable<byte[]> CancelImmediatelyEnumerable(
        CancellationTokenSource cts,
        [EnumeratorCancellation] CancellationToken ct = default)
    {
        cts.Cancel();
        await Task.CompletedTask;
        yield break;
    }

    /// <summary>
    /// Returns an async enumerable that yields one item, then cancels the CTS.
    /// </summary>
    private static async IAsyncEnumerable<byte[]> YieldThenCancelEnumerable(
        byte[] item,
        CancellationTokenSource cts,
        [EnumeratorCancellation] CancellationToken ct = default)
    {
        yield return item;
        cts.Cancel();
        await Task.CompletedTask;
    }

    /// <summary>
    /// Returns an empty async enumerable.
    /// </summary>
    private static async IAsyncEnumerable<byte[]> EmptyEnumerable(
        [EnumeratorCancellation] CancellationToken ct = default)
    {
        await Task.CompletedTask;
        yield break;
    }
}
