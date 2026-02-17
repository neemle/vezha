using MassTransit;
using Microsoft.Extensions.Logging;
using Moq;
using Vezha.AlertEvaluator.Consumers;
using Vezha.AlertEvaluator.Services;
using Vezha.Domain.Interfaces;
using Vezha.Domain.Messages;
using Vezha.UnitTests.Helpers;
using Xunit;

namespace Vezha.UnitTests.Services;

public class TelemetryConsumerTests
{
    private readonly Mock<IMetricsWriter> _mockMetricsWriter;
    private readonly Mock<IAlertWindowService> _mockWindowService;
    private readonly Mock<IPublishEndpoint> _mockPublish;
    private readonly TelemetryAcceptedConsumer _consumer;

    public TelemetryConsumerTests()
    {
        _mockMetricsWriter = new Mock<IMetricsWriter>();
        _mockWindowService = new Mock<IAlertWindowService>();
        _mockPublish = new Mock<IPublishEndpoint>();

        var (scopeFactory, _) = TestDbContextHelper.CreateScopeFactory();

        var evaluationService = new AlertEvaluationService(
            scopeFactory.Object,
            _mockWindowService.Object,
            _mockPublish.Object,
            Mock.Of<ILogger<AlertEvaluationService>>());

        _consumer = new TelemetryAcceptedConsumer(
            evaluationService,
            _mockMetricsWriter.Object,
            Mock.Of<ILogger<TelemetryAcceptedConsumer>>());
    }

    private static Mock<ConsumeContext<TelemetryAccepted>> CreateConsumeContext(TelemetryAccepted message)
    {
        var mockContext = new Mock<ConsumeContext<TelemetryAccepted>>();
        mockContext.Setup(c => c.Message).Returns(message);
        mockContext.Setup(c => c.CancellationToken).Returns(CancellationToken.None);
        return mockContext;
    }

    [Fact]
    public async Task Consume_WritesHostMetrics()
    {
        var serverId = Guid.NewGuid();
        var clusterId = Guid.NewGuid();
        var timestamp = DateTime.UtcNow;

        var message = new TelemetryAccepted(
            serverId, clusterId, "session-1", 1, timestamp,
            new List<MetricPointMessage>
            {
                new("cpu.usage", new Dictionary<string, string> { ["core"] = "0" }, 75.5),
                new("mem.used_pct", new Dictionary<string, string>(), 45.2)
            },
            new List<ProcessGroupMessage>());

        var context = CreateConsumeContext(message);

        await _consumer.Consume(context.Object);

        _mockMetricsWriter.Verify(
            w => w.WriteHostMetricsAsync(
                It.Is<IReadOnlyList<HostMetricRow>>(rows =>
                    rows.Count == 2 &&
                    rows[0].ServerId == serverId &&
                    rows[0].MetricKey == "cpu.usage" &&
                    rows[0].Value == 75.5 &&
                    rows[1].MetricKey == "mem.used_pct" &&
                    rows[1].Value == 45.2),
                It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task Consume_WritesProcessMetrics()
    {
        var serverId = Guid.NewGuid();
        var clusterId = Guid.NewGuid();
        var timestamp = DateTime.UtcNow;

        var message = new TelemetryAccepted(
            serverId, clusterId, "session-1", 1, timestamp,
            new List<MetricPointMessage>
            {
                new("cpu.usage", new Dictionary<string, string>(), 50.0)
            },
            new List<ProcessGroupMessage>
            {
                new("service", "nginx", new Dictionary<string, string> { ["pid"] = "1234" },
                    new List<MetricPointMessage>
                    {
                        new("proc.cpu", new Dictionary<string, string>(), 12.5),
                        new("proc.mem_rss", new Dictionary<string, string>(), 1024000)
                    },
                    true)
            });

        var context = CreateConsumeContext(message);

        await _consumer.Consume(context.Object);

        _mockMetricsWriter.Verify(
            w => w.WriteProcessMetricsAsync(
                It.Is<IReadOnlyList<ProcessMetricRow>>(rows =>
                    rows.Count == 2 &&
                    rows[0].ServerId == serverId &&
                    rows[0].GroupKind == "service" &&
                    rows[0].GroupId == "nginx" &&
                    rows[0].MetricKey == "proc.cpu" &&
                    rows[0].Value == 12.5 &&
                    rows[1].MetricKey == "proc.mem_rss"),
                It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task Consume_CallsEvaluate()
    {
        var serverId = Guid.NewGuid();
        var clusterId = Guid.NewGuid();
        var timestamp = DateTime.UtcNow;

        var message = new TelemetryAccepted(
            serverId, clusterId, "session-1", 1, timestamp,
            new List<MetricPointMessage>
            {
                new("cpu.usage", new Dictionary<string, string>(), 80.0)
            },
            new List<ProcessGroupMessage>());

        var context = CreateConsumeContext(message);

        // Set up window service to track that EvaluateAsync was called
        // (it calls GetWindowAsync internally for each metric)
        _mockWindowService
            .Setup(w => w.GetWindowAsync(clusterId, serverId, "cpu.usage", It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync((WindowState?)null);
        _mockWindowService
            .Setup(w => w.GetMetricWindowSecondsAsync(clusterId, "cpu.usage", It.IsAny<CancellationToken>()))
            .ReturnsAsync(10);

        await _consumer.Consume(context.Object);

        // Verify that the evaluation service was invoked by checking
        // that it interacted with the window service
        _mockWindowService.Verify(
            w => w.GetWindowAsync(clusterId, serverId, "cpu.usage", It.IsAny<string>(), It.IsAny<CancellationToken>()),
            Times.Once);
        _mockWindowService.Verify(
            w => w.SetWindowAsync(clusterId, serverId, "cpu.usage", It.IsAny<string>(), It.IsAny<WindowState>(), It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task Consume_WithEmptyMetrics_HandledGracefully()
    {
        var serverId = Guid.NewGuid();
        var clusterId = Guid.NewGuid();
        var timestamp = DateTime.UtcNow;

        var message = new TelemetryAccepted(
            serverId, clusterId, "session-1", 1, timestamp,
            new List<MetricPointMessage>(),
            new List<ProcessGroupMessage>());

        var context = CreateConsumeContext(message);

        await _consumer.Consume(context.Object);

        // Host metrics should still be called with an empty list
        _mockMetricsWriter.Verify(
            w => w.WriteHostMetricsAsync(
                It.Is<IReadOnlyList<HostMetricRow>>(rows => rows.Count == 0),
                It.IsAny<CancellationToken>()),
            Times.Once);

        // Process metrics should not be called since there are no process groups
        _mockMetricsWriter.Verify(
            w => w.WriteProcessMetricsAsync(
                It.IsAny<IReadOnlyList<ProcessMetricRow>>(),
                It.IsAny<CancellationToken>()),
            Times.Never);

        // No window service interaction since there are no metrics
        _mockWindowService.Verify(
            w => w.GetWindowAsync(It.IsAny<Guid>(), It.IsAny<Guid>(), It.IsAny<string>(), It.IsAny<string>(), It.IsAny<CancellationToken>()),
            Times.Never);
    }
}
