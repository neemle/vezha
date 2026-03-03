using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Moq;
using Vezha.AlertEvaluator.Services;
using Vezha.Domain.Entities;
using Vezha.Domain.Enums;
using Vezha.Domain.Interfaces;
using Vezha.Domain.Messages;
using Vezha.Infrastructure.Data;
using Vezha.UnitTests.Helpers;
using Xunit;

namespace Vezha.UnitTests.Services;

public class OfflineDetectionServiceTests
{
    private readonly BusinessDbContext _db;
    private readonly Mock<ISessionLeaseService> _mockLease;
    private readonly Mock<IEventBus> _mockPublish;
    private readonly OfflineDetectionService _service;

    public OfflineDetectionServiceTests()
    {
        var (scopeFactory, db) = TestDbContextHelper.CreateScopeFactory();
        _db = db;
        _mockLease = new Mock<ISessionLeaseService>();
        _mockPublish = new Mock<IEventBus>();

        _service = new OfflineDetectionService(
            scopeFactory.Object,
            _mockLease.Object,
            _mockPublish.Object,
            Mock.Of<IAuditService>(),
            Mock.Of<ILogger<OfflineDetectionService>>());
    }

    private async Task<(Guid ClusterId, Guid ServerId)> SeedClusterAndServer()
    {
        var customerId = Guid.NewGuid();
        _db.Customers.Add(new Customer
        {
            Id = customerId,
            Name = "Test Customer",
            LicenseLevel = LicenseLevel.Total,
            CreatedAt = DateTime.UtcNow
        });

        var ownerId = Guid.NewGuid();
        var owner = new User
        {
            Id = ownerId,
            Email = $"offline-test-{ownerId:N}@test.com",
            PasswordHash = "not-a-real-hash",
            Name = "Test Owner",
            CustomerId = customerId,
            CreatedAt = DateTime.UtcNow,
            UpdatedAt = DateTime.UtcNow
        };
        _db.Users.Add(owner);

        var clusterId = Guid.NewGuid();
        var serverId = Guid.NewGuid();
        var cluster = new Cluster
        {
            Id = clusterId,
            OwnerId = ownerId,
            Name = "Test Cluster",
            OfflineThresholdSeconds = 60,
            CreatedAt = DateTime.UtcNow
        };
        _db.Clusters.Add(cluster);

        var server = new Server
        {
            Id = serverId,
            ClusterId = clusterId,
            Name = "test-server",
            Hostname = "test-host",
            Os = "linux",
            CreatedAt = DateTime.UtcNow.AddMinutes(-5)
        };
        _db.Servers.Add(server);
        await _db.SaveChangesAsync();

        return (clusterId, serverId);
    }

    private Task InvokeCheckOfflineServersAsync()
    {
        var method = typeof(OfflineDetectionService).GetMethod(
            "CheckOfflineServersAsync",
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
        return (Task)method!.Invoke(_service, new object[] { CancellationToken.None })!;
    }

    [Fact]
    public async Task ServerOffline_CreatesIncident()
    {
        var (clusterId, serverId) = await SeedClusterAndServer();

        _mockLease
            .Setup(l => l.GetOwnerAsync(serverId, It.IsAny<CancellationToken>()))
            .ReturnsAsync((string?)null);

        await InvokeCheckOfflineServersAsync();

        var incidents = _db.Incidents.ToList();
        Assert.Single(incidents);

        var incident = incidents[0];
        Assert.Equal(serverId, incident.ServerId);
        Assert.Equal(clusterId, incident.ClusterId);
        Assert.Equal(IncidentType.ServerOffline, incident.Type);
        Assert.Equal(AlertSeverity.Crit, incident.Severity);
        Assert.True(incident.IsGlobal);
        Assert.Null(incident.EndedAt);

        _mockPublish.Verify(
            p => p.PublishAsync(
                It.Is<IncidentStarted>(i =>
                    i.ClusterId == clusterId &&
                    i.ServerId == serverId &&
                    i.Type == "ServerOffline" &&
                    i.Severity == "Crit"),
                It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task ServerOnline_NoIncident()
    {
        var (_, serverId) = await SeedClusterAndServer();

        _mockLease
            .Setup(l => l.GetOwnerAsync(serverId, It.IsAny<CancellationToken>()))
            .ReturnsAsync("ingress-instance-1");

        await InvokeCheckOfflineServersAsync();

        var incidents = _db.Incidents.ToList();
        Assert.Empty(incidents);

        _mockPublish.Verify(
            p => p.PublishAsync(It.IsAny<IncidentStarted>(), It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Fact]
    public async Task ExistingOpenIncident_SkipsDuplicate()
    {
        var (clusterId, serverId) = await SeedClusterAndServer();

        // Add an existing open incident
        _db.Incidents.Add(new Incident
        {
            Id = Guid.NewGuid(),
            ClusterId = clusterId,
            ServerId = serverId,
            Type = IncidentType.ServerOffline,
            Severity = AlertSeverity.Crit,
            IsGlobal = true,
            StartedAt = DateTime.UtcNow.AddMinutes(-5),
            EndedAt = null
        });
        await _db.SaveChangesAsync();

        _mockLease
            .Setup(l => l.GetOwnerAsync(serverId, It.IsAny<CancellationToken>()))
            .ReturnsAsync((string?)null);

        await InvokeCheckOfflineServersAsync();

        // Should still only have the original incident
        var incidents = _db.Incidents.ToList();
        Assert.Single(incidents);

        _mockPublish.Verify(
            p => p.PublishAsync(It.IsAny<IncidentStarted>(), It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Fact]
    public async Task MultipleServers_OnlyOfflineOnesGetIncidents()
    {
        var customerId = Guid.NewGuid();
        _db.Customers.Add(new Customer
        {
            Id = customerId,
            Name = "Test Customer",
            LicenseLevel = LicenseLevel.Total,
            CreatedAt = DateTime.UtcNow
        });

        var ownerId = Guid.NewGuid();
        _db.Users.Add(new User
        {
            Id = ownerId,
            Email = $"offline-multi-{ownerId:N}@test.com",
            PasswordHash = "not-a-real-hash",
            Name = "Test Owner",
            CustomerId = customerId,
            CreatedAt = DateTime.UtcNow,
            UpdatedAt = DateTime.UtcNow
        });

        var clusterId = Guid.NewGuid();
        _db.Clusters.Add(new Cluster
        {
            Id = clusterId,
            OwnerId = ownerId,
            Name = "Test Cluster",
            OfflineThresholdSeconds = 60,
            CreatedAt = DateTime.UtcNow
        });

        var onlineServerId = Guid.NewGuid();
        var offlineServer1Id = Guid.NewGuid();
        var offlineServer2Id = Guid.NewGuid();

        _db.Servers.Add(new Server { Id = onlineServerId, ClusterId = clusterId, Name = "online", Hostname = "h1", CreatedAt = DateTime.UtcNow.AddMinutes(-5) });
        _db.Servers.Add(new Server { Id = offlineServer1Id, ClusterId = clusterId, Name = "offline1", Hostname = "h2", CreatedAt = DateTime.UtcNow.AddMinutes(-5) });
        _db.Servers.Add(new Server { Id = offlineServer2Id, ClusterId = clusterId, Name = "offline2", Hostname = "h3", CreatedAt = DateTime.UtcNow.AddMinutes(-5) });
        await _db.SaveChangesAsync();

        _mockLease
            .Setup(l => l.GetOwnerAsync(onlineServerId, It.IsAny<CancellationToken>()))
            .ReturnsAsync("ingress-1");
        _mockLease
            .Setup(l => l.GetOwnerAsync(offlineServer1Id, It.IsAny<CancellationToken>()))
            .ReturnsAsync((string?)null);
        _mockLease
            .Setup(l => l.GetOwnerAsync(offlineServer2Id, It.IsAny<CancellationToken>()))
            .ReturnsAsync((string?)null);

        await InvokeCheckOfflineServersAsync();

        var incidents = _db.Incidents.ToList();
        Assert.Equal(2, incidents.Count);
        Assert.All(incidents, i => Assert.Equal(IncidentType.ServerOffline, i.Type));

        var serverIds = incidents.Select(i => i.ServerId).ToHashSet();
        Assert.Contains(offlineServer1Id, serverIds);
        Assert.Contains(offlineServer2Id, serverIds);
        Assert.DoesNotContain(onlineServerId, serverIds);

        _mockPublish.Verify(
            p => p.PublishAsync(It.IsAny<IncidentStarted>(), It.IsAny<CancellationToken>()),
            Times.Exactly(2));
    }

    [Fact]
    public async Task ClosedIncident_CreatesNewIncident()
    {
        var (clusterId, serverId) = await SeedClusterAndServer();

        // Add a closed (ended) incident
        _db.Incidents.Add(new Incident
        {
            Id = Guid.NewGuid(),
            ClusterId = clusterId,
            ServerId = serverId,
            Type = IncidentType.ServerOffline,
            Severity = AlertSeverity.Crit,
            IsGlobal = true,
            StartedAt = DateTime.UtcNow.AddHours(-2),
            EndedAt = DateTime.UtcNow.AddHours(-1) // This incident is closed
        });
        await _db.SaveChangesAsync();

        _mockLease
            .Setup(l => l.GetOwnerAsync(serverId, It.IsAny<CancellationToken>()))
            .ReturnsAsync((string?)null);

        await InvokeCheckOfflineServersAsync();

        // Should now have 2 incidents: the old closed one and a new open one
        var incidents = _db.Incidents.ToList();
        Assert.Equal(2, incidents.Count);

        var openIncidents = incidents.Where(i => i.EndedAt == null).ToList();
        Assert.Single(openIncidents);
        Assert.Equal(serverId, openIncidents[0].ServerId);

        _mockPublish.Verify(
            p => p.PublishAsync(It.IsAny<IncidentStarted>(), It.IsAny<CancellationToken>()),
            Times.Once);
    }
}
