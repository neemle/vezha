using MassTransit;
using Microsoft.Extensions.Logging;
using Moq;
using Vezha.AlertEvaluator.Consumers;
using Vezha.Domain.Entities;
using Vezha.Domain.Enums;
using Vezha.Domain.Messages;
using Vezha.Infrastructure.Data;
using Vezha.UnitTests.Helpers;
using Xunit;

namespace Vezha.UnitTests.Services;

public class RemovableStorageConsumerTests
{
    private readonly BusinessDbContext _db;
    private readonly Mock<IPublishEndpoint> _mockPublish;
    private readonly RemovableStorageConsumer _consumer;

    public RemovableStorageConsumerTests()
    {
        var (scopeFactory, db) = TestDbContextHelper.CreateScopeFactory();
        _db = db;
        _mockPublish = new Mock<IPublishEndpoint>();

        _consumer = new RemovableStorageConsumer(
            scopeFactory.Object,
            _mockPublish.Object,
            Mock.Of<ILogger<RemovableStorageConsumer>>());
    }

    private static Mock<ConsumeContext<RemovableStorageEventMessage>> CreateConsumeContext(
        RemovableStorageEventMessage message)
    {
        var mockContext = new Mock<ConsumeContext<RemovableStorageEventMessage>>();
        mockContext.Setup(c => c.Message).Returns(message);
        mockContext.Setup(c => c.CancellationToken).Returns(CancellationToken.None);
        return mockContext;
    }

    [Fact]
    public async Task Consume_CreatesIncident()
    {
        var serverId = Guid.NewGuid();
        var clusterId = Guid.NewGuid();
        var timestamp = DateTime.UtcNow;

        var message = new RemovableStorageEventMessage(
            serverId, clusterId, "session-1",
            "mounted", "sda1", "/media/usb0", "vfat",
            TotalBytes: 32000000000,
            FreeBytes: 16000000000,
            FreeDeltaBytes: -500000,
            FreeDeltaAvailable: true,
            Timestamp: timestamp);

        var context = CreateConsumeContext(message);

        await _consumer.Consume(context.Object);

        var incidents = _db.Incidents.ToList();
        Assert.Single(incidents);

        var incident = incidents[0];
        Assert.Equal(serverId, incident.ServerId);
        Assert.Equal(clusterId, incident.ClusterId);
        Assert.Equal(IncidentType.RemovableStorageChange, incident.Type);
        Assert.Equal(AlertSeverity.Warn, incident.Severity);
        Assert.True(incident.IsGlobal);
        Assert.Equal(timestamp, incident.StartedAt);
        Assert.Equal(timestamp, incident.EndedAt);
        Assert.NotNull(incident.MetadataJson);
        Assert.Contains("sda1", incident.MetadataJson);
        Assert.Contains("/media/usb0", incident.MetadataJson);

        // Also verify IncidentEvent was created
        var events = _db.IncidentEvents.ToList();
        Assert.Single(events);
        Assert.Equal(incident.Id, events[0].IncidentId);
        Assert.Equal("mounted", events[0].EventType);
        Assert.Contains("free space changed by", events[0].Message);
    }

    [Fact]
    public async Task Consume_PublishesIncidentStarted()
    {
        var serverId = Guid.NewGuid();
        var clusterId = Guid.NewGuid();
        var timestamp = DateTime.UtcNow;

        var message = new RemovableStorageEventMessage(
            serverId, clusterId, "session-1",
            "unmounted", "sdb1", "/media/usb1", "ntfs",
            TotalBytes: 64000000000,
            FreeBytes: 32000000000,
            FreeDeltaBytes: 0,
            FreeDeltaAvailable: false,
            Timestamp: timestamp);

        var context = CreateConsumeContext(message);

        await _consumer.Consume(context.Object);

        _mockPublish.Verify(
            p => p.Publish(
                It.Is<IncidentStarted>(i =>
                    i.ClusterId == clusterId &&
                    i.ServerId == serverId &&
                    i.Type == "RemovableStorageChange" &&
                    i.Severity == "Warn" &&
                    i.IsGlobal == true),
                It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task Consume_IncludesFreeDelta()
    {
        var serverId = Guid.NewGuid();
        var clusterId = Guid.NewGuid();
        var timestamp = DateTime.UtcNow;

        // Test with FreeDeltaAvailable = true
        var messageWithDelta = new RemovableStorageEventMessage(
            serverId, clusterId, "session-1",
            "mounted", "sda1", "/mnt/usb", "ext4",
            TotalBytes: 16000000000,
            FreeBytes: 8000000000,
            FreeDeltaBytes: -1024000,
            FreeDeltaAvailable: true,
            Timestamp: timestamp);

        var context1 = CreateConsumeContext(messageWithDelta);
        await _consumer.Consume(context1.Object);

        var incidents = _db.Incidents.ToList();
        Assert.Single(incidents);
        Assert.Contains("-1024000", incidents[0].MetadataJson!);

        var events = _db.IncidentEvents.ToList();
        Assert.Single(events);
        Assert.Contains("free space changed by -1024000 bytes while mounted", events[0].Message);

        // Test with FreeDeltaAvailable = false (separate consumer instance)
        var (scopeFactory2, db2) = TestDbContextHelper.CreateScopeFactory();
        var consumer2 = new RemovableStorageConsumer(
            scopeFactory2.Object,
            _mockPublish.Object,
            Mock.Of<ILogger<RemovableStorageConsumer>>());

        var messageWithoutDelta = new RemovableStorageEventMessage(
            serverId, clusterId, "session-2",
            "unmounted", "sda1", "/mnt/usb", "ext4",
            TotalBytes: 16000000000,
            FreeBytes: 8000000000,
            FreeDeltaBytes: 0,
            FreeDeltaAvailable: false,
            Timestamp: timestamp);

        var context2 = CreateConsumeContext(messageWithoutDelta);
        await consumer2.Consume(context2.Object);

        var events2 = db2.IncidentEvents.ToList();
        Assert.Single(events2);
        Assert.Contains("free space delta not available", events2[0].Message);
    }
}
