using MassTransit;
using Moq;
using Vezha.AuditExport.Consumers;
using Vezha.Domain.Enums;
using Vezha.Domain.Messages;
using Vezha.UnitTests.Helpers;
using Xunit;

namespace Vezha.UnitTests.Services;

public class AuditAppendConsumerTests
{
    [Fact]
    public async Task ValidMessage_CreatesAuditLog()
    {
        var (scopeFactory, db) = TestDbContextHelper.CreateScopeFactory();
        var consumer = new AuditAppendConsumer(scopeFactory.Object);

        var clusterId = Guid.NewGuid();
        var timestamp = DateTime.UtcNow;

        var message = new AuditAppend(
            ClusterId: clusterId,
            ActorType: "User",
            ActorId: "user-123",
            Action: "RuleCreate",
            ResourceType: "AlertRule",
            ResourceId: "rule-456",
            MetadataJson: """{"key":"value"}""",
            Ip: "10.0.0.1",
            Timestamp: timestamp
        );

        var mockContext = new Mock<ConsumeContext<AuditAppend>>();
        mockContext.Setup(c => c.Message).Returns(message);
        mockContext.Setup(c => c.CancellationToken).Returns(CancellationToken.None);

        await consumer.Consume(mockContext.Object);

        var log = db.AuditLogs.FirstOrDefault();
        Assert.NotNull(log);
        Assert.Equal(clusterId, log.ClusterId);
        Assert.Equal(ActorType.User, log.ActorType);
        Assert.Equal("user-123", log.ActorId);
        Assert.Equal(AuditAction.RuleCreate, log.Action);
        Assert.Equal("AlertRule", log.ResourceType);
        Assert.Equal("rule-456", log.ResourceId);
        Assert.Equal("""{"key":"value"}""", log.MetadataJson);
        Assert.Equal("10.0.0.1", log.Ip);
        Assert.Equal(timestamp, log.CreatedAt);
    }

    [Fact]
    public async Task ParsesEnums_Correctly()
    {
        var (scopeFactory, db) = TestDbContextHelper.CreateScopeFactory();
        var consumer = new AuditAppendConsumer(scopeFactory.Object);

        var message = new AuditAppend(
            ClusterId: Guid.NewGuid(),
            ActorType: "System",
            ActorId: "system",
            Action: "IncidentStart",
            ResourceType: "Incident",
            ResourceId: "inc-1",
            MetadataJson: null,
            Ip: null,
            Timestamp: DateTime.UtcNow
        );

        var mockContext = new Mock<ConsumeContext<AuditAppend>>();
        mockContext.Setup(c => c.Message).Returns(message);
        mockContext.Setup(c => c.CancellationToken).Returns(CancellationToken.None);

        await consumer.Consume(mockContext.Object);

        var log = db.AuditLogs.FirstOrDefault();
        Assert.NotNull(log);
        Assert.Equal(ActorType.System, log.ActorType);
        Assert.Equal(AuditAction.IncidentStart, log.Action);
        Assert.Null(log.MetadataJson);
        Assert.Null(log.Ip);
    }

    [Fact]
    public async Task UnknownEnumString_DefaultsToUnspecified()
    {
        var (scopeFactory, db) = TestDbContextHelper.CreateScopeFactory();
        var consumer = new AuditAppendConsumer(scopeFactory.Object);

        var message = new AuditAppend(
            ClusterId: Guid.NewGuid(),
            ActorType: "UnknownActorType",
            ActorId: "unknown",
            Action: "UnknownAction",
            ResourceType: "Resource",
            ResourceId: "res-1",
            MetadataJson: null,
            Ip: null,
            Timestamp: DateTime.UtcNow
        );

        var mockContext = new Mock<ConsumeContext<AuditAppend>>();
        mockContext.Setup(c => c.Message).Returns(message);
        mockContext.Setup(c => c.CancellationToken).Returns(CancellationToken.None);

        await consumer.Consume(mockContext.Object);

        var log = db.AuditLogs.FirstOrDefault();
        Assert.NotNull(log);
        // When TryParse fails, default(enum) = Unspecified (0)
        Assert.Equal(ActorType.Unspecified, log.ActorType);
        Assert.Equal(AuditAction.Unspecified, log.Action);
    }
}
