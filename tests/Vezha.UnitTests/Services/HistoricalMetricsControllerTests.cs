using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Moq;
using Vezha.BusinessApi.Controllers;
using Vezha.Domain.Entities;
using Vezha.Domain.Enums;
using Vezha.Domain.Interfaces;
using Xunit;

namespace Vezha.UnitTests.Services;

public class HistoricalMetricsControllerTests
{
    private readonly HistoricalMetricsController _controller;
    private readonly TestDbContext _db;
    private readonly Mock<IMetricsReader> _metricsReader;
    private Guid _currentUserId;

    public HistoricalMetricsControllerTests()
    {
        var options = new DbContextOptionsBuilder<TestDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;
        _db = new TestDbContext(options);
        _metricsReader = new Mock<IMetricsReader>();
        _controller = new HistoricalMetricsController(_db, _metricsReader.Object);
        _currentUserId = Guid.NewGuid();
        SetUser(_currentUserId, isPlatformAdmin: false);
    }

    private void SetUser(Guid userId, bool isPlatformAdmin = false)
    {
        _currentUserId = userId;
        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, userId.ToString()),
            new("is_platform_admin", isPlatformAdmin ? "true" : "false")
        };
        var identity = new ClaimsIdentity(claims, "Test");
        _controller.ControllerContext = new ControllerContext
        {
            HttpContext = new DefaultHttpContext
            {
                User = new ClaimsPrincipal(identity)
            }
        };
    }

    private (User User, Customer Customer) CreateUserWithCustomer(
        Guid? userId = null,
        string name = "Acme",
        LicenseLevel licenseLevel = LicenseLevel.Level360)
    {
        var customer = new Customer
        {
            Id = Guid.NewGuid(),
            Name = $"{name}-Customer",
            LicenseLevel = licenseLevel,
            CreatedAt = DateTime.UtcNow.AddDays(-31)
        };
        _db.Customers.Add(customer);

        var id = userId ?? Guid.NewGuid();
        var user = new User
        {
            Id = id,
            Name = name,
            Email = $"{name.ToLower()}-{id:N}@test.com",
            PasswordHash = "hash",
            CustomerId = customer.Id,
            CreatedAt = DateTime.UtcNow
        };
        _db.Users.Add(user);
        return (user, customer);
    }

    private (Server Server, Cluster Cluster) CreateServerWithCluster(
        User owner, LicenseLevel? licenseLevel = null)
    {
        var cluster = new Cluster
        {
            Id = Guid.NewGuid(),
            OwnerId = owner.Id,
            Name = "TestCluster",
            CreatedAt = DateTime.UtcNow
        };
        _db.Clusters.Add(cluster);

        var server = new Server
        {
            Id = Guid.NewGuid(),
            ClusterId = cluster.Id,
            Name = "web-01",
            Hostname = "web-01.prod",
            Os = "linux",
            CreatedAt = DateTime.UtcNow
        };
        _db.Servers.Add(server);

        return (server, cluster);
    }

    private void GrantClusterAccess(Guid clusterId, Guid userId)
    {
        _db.ClusterAccessGrants.Add(new ClusterAccessGrant
        {
            Id = Guid.NewGuid(),
            ClusterId = clusterId,
            UserId = userId,
            Role = ClusterRole.Viewer,
            CreatedAt = DateTime.UtcNow
        });
    }

    private static DateTime From => DateTime.UtcNow.AddHours(-1);
    private static DateTime To => DateTime.UtcNow;

    [Fact]
    public async Task GetHistoricalMetrics_ReturnsNotFound_WhenServerNotExists()
    {
        SetUser(_currentUserId, isPlatformAdmin: true);

        var result = await _controller.GetHistoricalMetrics(
            Guid.NewGuid(), From, To, ct: CancellationToken.None);

        Assert.IsType<NotFoundResult>(result);
    }

    [Fact]
    public async Task GetHistoricalMetrics_ReturnsForbid_WhenNoAccess()
    {
        var (user, _) = CreateUserWithCustomer();
        var (server, _) = CreateServerWithCluster(user);
        await _db.SaveChangesAsync();

        var otherUser = Guid.NewGuid();
        SetUser(otherUser, isPlatformAdmin: false);

        var result = await _controller.GetHistoricalMetrics(
            server.Id, From, To, ct: CancellationToken.None);

        Assert.IsType<ForbidResult>(result);
    }

    [Fact]
    public async Task GetHistoricalMetrics_ReturnsHostMetrics_ForLevel360()
    {
        var (user, _) = CreateUserWithCustomer(
            licenseLevel: LicenseLevel.Level360);
        var (server, cluster) = CreateServerWithCluster(user);
        GrantClusterAccess(cluster.Id, _currentUserId);
        await _db.SaveChangesAsync();

        _metricsReader.Setup(m => m.GetHistoricalHostMetricsAsync(
                server.Id, It.IsAny<DateTime>(), It.IsAny<DateTime>(),
                It.IsAny<TimeSpan>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new List<HistoricalHostMetric>
            {
                new(DateTime.UtcNow, "cpu.total_pct", 42.5)
            });

        var result = await _controller.GetHistoricalMetrics(
            server.Id, From, To, ct: CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result);
        Assert.NotNull(okResult.Value);
    }

    [Fact]
    public async Task GetHistoricalMetrics_IncludesProcessMetrics_ForLevel720()
    {
        var (user, _) = CreateUserWithCustomer(
            licenseLevel: LicenseLevel.Level720);
        var (server, cluster) = CreateServerWithCluster(user);
        GrantClusterAccess(cluster.Id, _currentUserId);
        await _db.SaveChangesAsync();

        _metricsReader.Setup(m => m.GetHistoricalHostMetricsAsync(
                server.Id, It.IsAny<DateTime>(), It.IsAny<DateTime>(),
                It.IsAny<TimeSpan>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new List<HistoricalHostMetric>());

        _metricsReader.Setup(m => m.GetHistoricalProcessMetricsAsync(
                server.Id, It.IsAny<DateTime>(), It.IsAny<DateTime>(),
                It.IsAny<TimeSpan>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new List<HistoricalProcessMetric>
            {
                new(DateTime.UtcNow, "host", "nginx", "proc.cpu_pct", 12.3)
            });

        var result = await _controller.GetHistoricalMetrics(
            server.Id, From, To, ct: CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result);
        Assert.NotNull(okResult.Value);
        _metricsReader.Verify(m => m.GetHistoricalProcessMetricsAsync(
            server.Id, It.IsAny<DateTime>(), It.IsAny<DateTime>(),
            It.IsAny<TimeSpan>(), It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task GetHistoricalMetrics_ExcludesProcessMetrics_ForLevel360()
    {
        var (user, _) = CreateUserWithCustomer(
            licenseLevel: LicenseLevel.Level360);
        var (server, cluster) = CreateServerWithCluster(user);
        GrantClusterAccess(cluster.Id, _currentUserId);
        await _db.SaveChangesAsync();

        _metricsReader.Setup(m => m.GetHistoricalHostMetricsAsync(
                server.Id, It.IsAny<DateTime>(), It.IsAny<DateTime>(),
                It.IsAny<TimeSpan>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new List<HistoricalHostMetric>());

        var result = await _controller.GetHistoricalMetrics(
            server.Id, From, To, ct: CancellationToken.None);

        Assert.IsType<OkObjectResult>(result);
        _metricsReader.Verify(m => m.GetHistoricalProcessMetricsAsync(
            It.IsAny<Guid>(), It.IsAny<DateTime>(), It.IsAny<DateTime>(),
            It.IsAny<TimeSpan>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task GetHistoricalMetrics_ValidatesDateRange_Max7Days()
    {
        SetUser(_currentUserId, isPlatformAdmin: true);

        var from = DateTime.UtcNow.AddDays(-8);
        var to = DateTime.UtcNow;

        var result = await _controller.GetHistoricalMetrics(
            Guid.NewGuid(), from, to, ct: CancellationToken.None);

        var badRequest = Assert.IsType<BadRequestObjectResult>(result);
        Assert.NotNull(badRequest.Value);
    }

    [Fact]
    public async Task GetHistoricalMetrics_ValidatesFromNotOlderThan30Days()
    {
        SetUser(_currentUserId, isPlatformAdmin: true);

        var from = DateTime.UtcNow.AddDays(-31);
        var to = DateTime.UtcNow.AddDays(-25);

        var result = await _controller.GetHistoricalMetrics(
            Guid.NewGuid(), from, to, ct: CancellationToken.None);

        var badRequest = Assert.IsType<BadRequestObjectResult>(result);
        Assert.NotNull(badRequest.Value);
    }

    [Fact]
    public async Task GetHistoricalMetrics_DefaultInterval_5Minutes()
    {
        var (user, _) = CreateUserWithCustomer();
        var (server, cluster) = CreateServerWithCluster(user);
        GrantClusterAccess(cluster.Id, _currentUserId);
        await _db.SaveChangesAsync();

        _metricsReader.Setup(m => m.GetHistoricalHostMetricsAsync(
                server.Id, It.IsAny<DateTime>(), It.IsAny<DateTime>(),
                TimeSpan.FromMinutes(5), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new List<HistoricalHostMetric>());

        await _controller.GetHistoricalMetrics(
            server.Id, From, To, ct: CancellationToken.None);

        _metricsReader.Verify(m => m.GetHistoricalHostMetricsAsync(
            server.Id, It.IsAny<DateTime>(), It.IsAny<DateTime>(),
            TimeSpan.FromMinutes(5), It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task GetHistoricalMetrics_ClampsInterval_1to60()
    {
        var (user, _) = CreateUserWithCustomer();
        var (server, cluster) = CreateServerWithCluster(user);
        GrantClusterAccess(cluster.Id, _currentUserId);
        await _db.SaveChangesAsync();

        _metricsReader.Setup(m => m.GetHistoricalHostMetricsAsync(
                server.Id, It.IsAny<DateTime>(), It.IsAny<DateTime>(),
                It.IsAny<TimeSpan>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new List<HistoricalHostMetric>());

        await _controller.GetHistoricalMetrics(
            server.Id, From, To, intervalMinutes: 0, ct: CancellationToken.None);

        _metricsReader.Verify(m => m.GetHistoricalHostMetricsAsync(
            server.Id, It.IsAny<DateTime>(), It.IsAny<DateTime>(),
            TimeSpan.FromMinutes(1), It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task GetHistoricalMetrics_PlatformAdmin_CanAccessAnyServer()
    {
        var (user, _) = CreateUserWithCustomer();
        var (server, _) = CreateServerWithCluster(user);
        await _db.SaveChangesAsync();

        SetUser(Guid.NewGuid(), isPlatformAdmin: true);

        _metricsReader.Setup(m => m.GetHistoricalHostMetricsAsync(
                server.Id, It.IsAny<DateTime>(), It.IsAny<DateTime>(),
                It.IsAny<TimeSpan>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new List<HistoricalHostMetric>());

        var result = await _controller.GetHistoricalMetrics(
            server.Id, From, To, ct: CancellationToken.None);

        Assert.IsType<OkObjectResult>(result);
    }
}
