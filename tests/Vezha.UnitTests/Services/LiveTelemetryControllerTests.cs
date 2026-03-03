using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Moq;
using Vezha.BusinessApi.Controllers;
using Vezha.Domain.Entities;
using Vezha.Domain.Enums;
using Vezha.Domain.Interfaces;
using Xunit;

namespace Vezha.UnitTests.Services;

public class LiveTelemetryControllerTests
{
    private readonly LiveTelemetryController _controller;
    private readonly TestDbContext _db;
    private readonly Mock<ILiveViewPublisher> _liveViewPublisher;
    private readonly Guid _userId = Guid.NewGuid();
    private DefaultHttpContext _httpContext = null!;

    public LiveTelemetryControllerTests()
    {
        var options = new DbContextOptionsBuilder<TestDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;
        _db = new TestDbContext(options);
        _liveViewPublisher = new Mock<ILiveViewPublisher>();
        var metricsReader = new Mock<IMetricsReader>();
        metricsReader.Setup(m => m.GetLatestHostMetricsAsync(
                It.IsAny<IEnumerable<Guid>>(), It.IsAny<DateTime>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new List<LatestHostMetric>());
        var logger = new Mock<ILogger<LiveTelemetryController>>();
        _controller = new LiveTelemetryController(
            _liveViewPublisher.Object, _db, metricsReader.Object, logger.Object);
        SetUser(_userId);
    }

    private void SetUser(Guid userId, bool isPlatformAdmin = false)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, userId.ToString()),
            new("is_platform_admin", isPlatformAdmin ? "true" : "false")
        };
        var identity = new ClaimsIdentity(claims, "Test");
        _httpContext = new DefaultHttpContext { User = new ClaimsPrincipal(identity) };
        _httpContext.Response.Body = new MemoryStream();
        _controller.ControllerContext = new ControllerContext
        {
            HttpContext = _httpContext
        };
    }

    private async Task SeedGrant(Guid clusterId, Guid userId, ClusterRole role)
    {
        _db.ClusterAccessGrants.Add(new ClusterAccessGrant
        {
            Id = Guid.NewGuid(), ClusterId = clusterId, UserId = userId,
            Role = role, CreatedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();
    }

    private async Task<(Guid serverId, Guid clusterId)> SeedServerWithCluster()
    {
        var customerId = Guid.NewGuid();
        var ownerId = Guid.NewGuid();
        var clusterId = Guid.NewGuid();
        var serverId = Guid.NewGuid();

        _db.Customers.Add(new Customer
        {
            Id = customerId, Name = "test-customer",
            LicenseLevel = LicenseLevel.Level360,
            CreatedAt = DateTime.UtcNow.AddDays(-60)
        });
        _db.Users.Add(new User
        {
            Id = ownerId, Email = "owner@test.com", PasswordHash = "x",
            Name = "Owner", CustomerId = customerId, CreatedAt = DateTime.UtcNow
        });
        _db.Clusters.Add(new Cluster
        {
            Id = clusterId, OwnerId = ownerId, Name = "test-cluster",
            CreatedAt = DateTime.UtcNow
        });
        _db.Servers.Add(new Server
        {
            Id = serverId, ClusterId = clusterId,
            Name = "srv-01", Hostname = "srv-01.prod", Os = "linux",
            CreatedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();
        return (serverId, clusterId);
    }

    [Fact]
    public async Task StreamTelemetry_NonMember_Returns403()
    {
        var (serverId, _) = await SeedServerWithCluster();

        await _controller.StreamTelemetry(serverId, false, false, false, CancellationToken.None);

        Assert.Equal(403, _httpContext.Response.StatusCode);
    }

    [Fact]
    public async Task StreamTelemetry_ServerNotFound_Returns404()
    {
        await _controller.StreamTelemetry(Guid.NewGuid(), false, false, false, CancellationToken.None);

        Assert.Equal(404, _httpContext.Response.StatusCode);
    }

    [Fact]
    public async Task StreamTelemetry_Member_SetsEventStreamHeaders()
    {
        var (serverId, clusterId) = await SeedServerWithCluster();
        await SeedGrant(clusterId, _userId, ClusterRole.Viewer);

        _liveViewPublisher.Setup(p => p.SubscribeAsync(serverId, It.IsAny<CancellationToken>()))
            .Returns(EmptyAsyncEnumerable());

        await _controller.StreamTelemetry(serverId, false, false, false, CancellationToken.None);

        Assert.Equal("text/event-stream", _httpContext.Response.Headers.ContentType.ToString());
    }

    [Fact]
    public async Task StreamTelemetry_IncludeProcesses_LicenseBelow720_Returns403()
    {
        var (serverId, clusterId) = await SeedServerWithCluster();
        await SeedGrant(clusterId, _userId, ClusterRole.Viewer);

        await _controller.StreamTelemetry(serverId, true, false, false, CancellationToken.None);

        Assert.Equal(403, _httpContext.Response.StatusCode);
    }

    [Fact]
    public async Task StreamTelemetry_IncludeServices_LicenseBelow720_Returns403()
    {
        var (serverId, clusterId) = await SeedServerWithCluster();
        await SeedGrant(clusterId, _userId, ClusterRole.Viewer);

        await _controller.StreamTelemetry(serverId, false, true, false, CancellationToken.None);

        Assert.Equal(403, _httpContext.Response.StatusCode);
    }

    private static async IAsyncEnumerable<byte[]> EmptyAsyncEnumerable()
    {
        await Task.CompletedTask;
        yield break;
    }
}
