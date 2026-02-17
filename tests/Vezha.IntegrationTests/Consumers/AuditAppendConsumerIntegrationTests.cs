using MassTransit;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using Vezha.AuditExport.Consumers;
using Vezha.Domain.Entities;
using Vezha.Domain.Enums;
using Vezha.Domain.Messages;
using Vezha.Infrastructure.Data;
using Vezha.IntegrationTests.Fixtures;
using Xunit;

namespace Vezha.IntegrationTests.Consumers;

public class AuditAppendConsumerIntegrationTests : IClassFixture<VezhaWebApplicationFactory>
{
    private readonly VezhaWebApplicationFactory _factory;

    public AuditAppendConsumerIntegrationTests(VezhaWebApplicationFactory factory)
    {
        _factory = factory;
    }

    /// <summary>
    /// Seeds a User (owner) and Cluster for audit log association. Returns the clusterId.
    /// </summary>
    private async Task<Guid> SeedClusterAsync()
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<BusinessDbContext>();

        var ownerId = Guid.NewGuid();
        var clusterId = Guid.NewGuid();

        db.Users.Add(new User
        {
            Id = ownerId,
            Email = $"audit-consumer-owner-{ownerId:N}@test.com",
            PasswordHash = "not-a-real-hash",
            Name = $"AuditConsumerTestOwner-{ownerId:N}",
            LicenseLevel = LicenseLevel.Total,
            LicenseExpiresAt = DateTime.UtcNow.AddYears(1),
            IpMismatchPolicy = IpMismatchPolicy.Reject,
            CreatedAt = DateTime.UtcNow,
            UpdatedAt = DateTime.UtcNow
        });

        db.Clusters.Add(new Cluster
        {
            Id = clusterId,
            OwnerId = ownerId,
            Name = $"AuditConsumerTestCluster-{clusterId:N}",
            OfflineThresholdSeconds = 60,
            CreatedAt = DateTime.UtcNow
        });

        await db.SaveChangesAsync();
        return clusterId;
    }

    [Fact]
    public async Task ValidMessage_CreatesAuditLog()
    {
        var clusterId = await SeedClusterAsync();
        var actorId = Guid.NewGuid().ToString();
        var resourceId = Guid.NewGuid().ToString();
        var timestamp = DateTime.UtcNow;

        var message = new AuditAppend(
            ClusterId: clusterId,
            ActorType: "User",
            ActorId: actorId,
            Action: "Connect",
            ResourceType: "Server",
            ResourceId: resourceId,
            MetadataJson: "{\"source\":\"integration-test\"}",
            Ip: "192.168.1.100",
            Timestamp: timestamp);

        // Create the consumer using the factory's service scope factory
        var scopeFactory = _factory.Services.GetRequiredService<IServiceScopeFactory>();
        var consumer = new AuditAppendConsumer(scopeFactory);

        // Create a mock ConsumeContext
        var mockContext = new Mock<ConsumeContext<AuditAppend>>();
        mockContext.Setup(c => c.Message).Returns(message);
        mockContext.Setup(c => c.CancellationToken).Returns(CancellationToken.None);

        // Consume the message
        await consumer.Consume(mockContext.Object);

        // Verify the audit log was created in the database
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<BusinessDbContext>();

        var auditLog = await db.AuditLogs
            .Where(a => a.ClusterId == clusterId && a.ActorId == actorId && a.ResourceId == resourceId)
            .FirstOrDefaultAsync();

        Assert.NotNull(auditLog);
        Assert.Equal(clusterId, auditLog.ClusterId);
        Assert.Equal(ActorType.User, auditLog.ActorType);
        Assert.Equal(actorId, auditLog.ActorId);
        Assert.Equal(AuditAction.Connect, auditLog.Action);
        Assert.Equal("Server", auditLog.ResourceType);
        Assert.Equal(resourceId, auditLog.ResourceId);
        Assert.Equal("{\"source\":\"integration-test\"}", auditLog.MetadataJson);
        Assert.Equal("192.168.1.100", auditLog.Ip);
        Assert.Equal(timestamp, auditLog.CreatedAt);
        Assert.NotEqual(Guid.Empty, auditLog.Id);
    }

    [Fact]
    public async Task ParsesEnums_Correctly()
    {
        var clusterId = await SeedClusterAsync();
        var actorId = Guid.NewGuid().ToString();
        var resourceId = Guid.NewGuid().ToString();
        var timestamp = DateTime.UtcNow;

        // Test various enum string values to ensure parsing works
        var testCases = new[]
        {
            (ActorTypeStr: "System", ActionStr: "PolicyChange",
             ExpectedActorType: ActorType.System, ExpectedAction: AuditAction.PolicyChange),
            (ActorTypeStr: "Agent", ActionStr: "Disconnect",
             ExpectedActorType: ActorType.Agent, ExpectedAction: AuditAction.Disconnect),
            (ActorTypeStr: "PlatformAdmin", ActionStr: "LicenseChange",
             ExpectedActorType: ActorType.PlatformAdmin, ExpectedAction: AuditAction.LicenseChange),
        };

        var scopeFactory = _factory.Services.GetRequiredService<IServiceScopeFactory>();

        foreach (var testCase in testCases)
        {
            var uniqueActorId = $"{actorId}-{testCase.ActorTypeStr}";
            var uniqueResourceId = $"{resourceId}-{testCase.ActionStr}";

            var message = new AuditAppend(
                ClusterId: clusterId,
                ActorType: testCase.ActorTypeStr,
                ActorId: uniqueActorId,
                Action: testCase.ActionStr,
                ResourceType: "User",
                ResourceId: uniqueResourceId,
                MetadataJson: null,
                Ip: null,
                Timestamp: timestamp);

            var consumer = new AuditAppendConsumer(scopeFactory);

            var mockContext = new Mock<ConsumeContext<AuditAppend>>();
            mockContext.Setup(c => c.Message).Returns(message);
            mockContext.Setup(c => c.CancellationToken).Returns(CancellationToken.None);

            await consumer.Consume(mockContext.Object);

            // Verify the enum values were parsed correctly
            using var scope = _factory.Services.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<BusinessDbContext>();

            var auditLog = await db.AuditLogs
                .Where(a => a.ClusterId == clusterId
                    && a.ActorId == uniqueActorId
                    && a.ResourceId == uniqueResourceId)
                .FirstOrDefaultAsync();

            Assert.NotNull(auditLog);
            Assert.Equal(testCase.ExpectedActorType, auditLog.ActorType);
            Assert.Equal(testCase.ExpectedAction, auditLog.Action);
            Assert.Equal("User", auditLog.ResourceType);
            Assert.Null(auditLog.MetadataJson);
            Assert.Null(auditLog.Ip);
        }
    }
}
