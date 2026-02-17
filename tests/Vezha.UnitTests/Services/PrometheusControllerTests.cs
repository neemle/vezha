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

public class PrometheusControllerTests
{
    private readonly PrometheusController _controller;
    private readonly TestDbContext _db;
    private readonly Mock<IMetricsReader> _metricsReader;
    private Guid _currentUserId;

    public PrometheusControllerTests()
    {
        var options = new DbContextOptionsBuilder<TestDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;
        _db = new TestDbContext(options);
        _metricsReader = new Mock<IMetricsReader>();
        _controller = new PrometheusController(_db, _metricsReader.Object);
        _currentUserId = Guid.NewGuid();
        SetUser(_currentUserId, isPlatformAdmin: true);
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
            HttpContext = new DefaultHttpContext { User = new ClaimsPrincipal(identity) }
        };
    }

    [Fact]
    public async Task GetUserMetrics_ReturnsNotFound_WhenUserNotExists()
    {
        var result = await _controller.GetUserMetrics(Guid.NewGuid(), CancellationToken.None);

        Assert.IsType<NotFoundResult>(result);
    }

    [Fact]
    public async Task GetUserMetrics_ReturnsNoServersMessage_WhenNoServers()
    {
        var user = new User
        {
            Id = Guid.NewGuid(), Name = "Empty", Email = $"empty-{Guid.NewGuid():N}@test.com",
            PasswordHash = "hash",
            LicenseLevel = LicenseLevel.Level360,
            IpMismatchPolicy = IpMismatchPolicy.Reject, CreatedAt = DateTime.UtcNow
        };
        _db.Users.Add(user);
        await _db.SaveChangesAsync();

        var result = await _controller.GetUserMetrics(user.Id, CancellationToken.None);

        var contentResult = Assert.IsType<ContentResult>(result);
        Assert.Contains("No servers found", contentResult.Content!);
        Assert.Equal("text/plain", contentResult.ContentType);
    }

    [Fact]
    public async Task GetUserMetrics_ReturnsServerInfo_WhenServersExist()
    {
        var user = new User
        {
            Id = Guid.NewGuid(), Name = "Acme", Email = $"acme-{Guid.NewGuid():N}@test.com",
            PasswordHash = "hash",
            LicenseLevel = LicenseLevel.Level360,
            IpMismatchPolicy = IpMismatchPolicy.Reject, CreatedAt = DateTime.UtcNow
        };
        _db.Users.Add(user);

        var cluster = new Cluster
        {
            Id = Guid.NewGuid(), OwnerId = user.Id, Name = "Prod",
            CreatedAt = DateTime.UtcNow
        };
        _db.Clusters.Add(cluster);

        var server = new Server
        {
            Id = Guid.NewGuid(), ClusterId = cluster.Id,
            Name = "web-01", Hostname = "web-01.prod", Os = "linux",
            CreatedAt = DateTime.UtcNow
        };
        _db.Servers.Add(server);
        await _db.SaveChangesAsync();

        _metricsReader.Setup(m => m.GetLatestHostMetricsAsync(
                It.IsAny<IEnumerable<Guid>>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new List<LatestHostMetric>());

        var result = await _controller.GetUserMetrics(user.Id, CancellationToken.None);

        var contentResult = Assert.IsType<ContentResult>(result);
        Assert.Contains("vezha_server_info", contentResult.Content!);
        Assert.Contains("web-01", contentResult.Content!);
        Assert.Contains("vezha_user_servers_total", contentResult.Content!);
    }

    [Fact]
    public async Task GetUserMetrics_IncludesHostMetrics()
    {
        var user = new User
        {
            Id = Guid.NewGuid(), Name = "Acme", Email = $"acme-{Guid.NewGuid():N}@test.com",
            PasswordHash = "hash",
            LicenseLevel = LicenseLevel.Level360,
            IpMismatchPolicy = IpMismatchPolicy.Reject, CreatedAt = DateTime.UtcNow
        };
        _db.Users.Add(user);

        var cluster = new Cluster
        {
            Id = Guid.NewGuid(), OwnerId = user.Id, Name = "Prod",
            CreatedAt = DateTime.UtcNow
        };
        _db.Clusters.Add(cluster);

        var serverId = Guid.NewGuid();
        _db.Servers.Add(new Server
        {
            Id = serverId, ClusterId = cluster.Id,
            Name = "web-01", Hostname = "web-01.prod", Os = "linux",
            CreatedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();

        _metricsReader.Setup(m => m.GetLatestHostMetricsAsync(
                It.IsAny<IEnumerable<Guid>>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new List<LatestHostMetric>
            {
                new(serverId, "cpu.total_pct", 42.5, DateTime.UtcNow),
                new(serverId, "mem.ram_used_mib", 8192, DateTime.UtcNow)
            });

        var result = await _controller.GetUserMetrics(user.Id, CancellationToken.None);

        var contentResult = Assert.IsType<ContentResult>(result);
        Assert.Contains("vezha_host_cpu_total_pct", contentResult.Content!);
        Assert.Contains("42.5", contentResult.Content!);
        Assert.Contains("vezha_host_mem_ram_used_mib", contentResult.Content!);
        Assert.Contains("8192", contentResult.Content!);
    }

    [Fact]
    public async Task GetUserMetrics_IncludesProcessMetrics_WhenLevel720()
    {
        var user = new User
        {
            Id = Guid.NewGuid(), Name = "Pro", Email = $"pro-{Guid.NewGuid():N}@test.com",
            PasswordHash = "hash",
            LicenseLevel = LicenseLevel.Level720,
            IpMismatchPolicy = IpMismatchPolicy.Reject, CreatedAt = DateTime.UtcNow
        };
        _db.Users.Add(user);

        var cluster = new Cluster
        {
            Id = Guid.NewGuid(), OwnerId = user.Id, Name = "Prod",
            CreatedAt = DateTime.UtcNow
        };
        _db.Clusters.Add(cluster);

        var serverId = Guid.NewGuid();
        _db.Servers.Add(new Server
        {
            Id = serverId, ClusterId = cluster.Id,
            Name = "app-01", Hostname = "app-01.prod", Os = "linux",
            CreatedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();

        _metricsReader.Setup(m => m.GetLatestHostMetricsAsync(
                It.IsAny<IEnumerable<Guid>>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new List<LatestHostMetric>());

        _metricsReader.Setup(m => m.GetLatestProcessMetricsAsync(
                It.IsAny<IEnumerable<Guid>>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new List<LatestProcessMetric>
            {
                new(serverId, "host", "nginx", "proc.cpu_pct", 12.3, DateTime.UtcNow)
            });

        var result = await _controller.GetUserMetrics(user.Id, CancellationToken.None);

        var contentResult = Assert.IsType<ContentResult>(result);
        Assert.Contains("vezha_process_proc_cpu_pct", contentResult.Content!);
        Assert.Contains("nginx", contentResult.Content!);
        Assert.Contains("12.3", contentResult.Content!);
    }

    [Fact]
    public async Task GetUserMetrics_ExcludesProcessMetrics_WhenLevel360()
    {
        var user = new User
        {
            Id = Guid.NewGuid(), Name = "Basic", Email = $"basic-{Guid.NewGuid():N}@test.com",
            PasswordHash = "hash",
            LicenseLevel = LicenseLevel.Level360,
            IpMismatchPolicy = IpMismatchPolicy.Reject, CreatedAt = DateTime.UtcNow
        };
        _db.Users.Add(user);

        var cluster = new Cluster
        {
            Id = Guid.NewGuid(), OwnerId = user.Id, Name = "Prod",
            CreatedAt = DateTime.UtcNow
        };
        _db.Clusters.Add(cluster);

        _db.Servers.Add(new Server
        {
            Id = Guid.NewGuid(), ClusterId = cluster.Id,
            Name = "srv-01", Hostname = "srv-01.prod", Os = "linux",
            CreatedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();

        _metricsReader.Setup(m => m.GetLatestHostMetricsAsync(
                It.IsAny<IEnumerable<Guid>>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new List<LatestHostMetric>());

        var result = await _controller.GetUserMetrics(user.Id, CancellationToken.None);

        var contentResult = Assert.IsType<ContentResult>(result);
        Assert.DoesNotContain("vezha_process_", contentResult.Content!);
        _metricsReader.Verify(m => m.GetLatestProcessMetricsAsync(
            It.IsAny<IEnumerable<Guid>>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task GetUserMetrics_EscapesLabels()
    {
        var user = new User
        {
            Id = Guid.NewGuid(), Name = "Acme", Email = $"acme-{Guid.NewGuid():N}@test.com",
            PasswordHash = "hash",
            LicenseLevel = LicenseLevel.Level360,
            IpMismatchPolicy = IpMismatchPolicy.Reject, CreatedAt = DateTime.UtcNow
        };
        _db.Users.Add(user);

        var cluster = new Cluster
        {
            Id = Guid.NewGuid(), OwnerId = user.Id, Name = "Prod\"Cluster",
            CreatedAt = DateTime.UtcNow
        };
        _db.Clusters.Add(cluster);

        _db.Servers.Add(new Server
        {
            Id = Guid.NewGuid(), ClusterId = cluster.Id,
            Name = "srv\\01", Hostname = "srv\n01", Os = "linux",
            CreatedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();

        _metricsReader.Setup(m => m.GetLatestHostMetricsAsync(
                It.IsAny<IEnumerable<Guid>>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new List<LatestHostMetric>());

        var result = await _controller.GetUserMetrics(user.Id, CancellationToken.None);

        var contentResult = Assert.IsType<ContentResult>(result);
        Assert.Contains("srv\\\\01", contentResult.Content!);
        Assert.Contains("Prod\\\"Cluster", contentResult.Content!);
        Assert.Contains("srv\\n01", contentResult.Content!);
    }

    [Fact]
    public async Task GetUserMetrics_SelfAccess_Succeeds()
    {
        var user = new User
        {
            Id = _currentUserId, Name = "Self", Email = $"self-{Guid.NewGuid():N}@test.com",
            PasswordHash = "hash",
            LicenseLevel = LicenseLevel.Level360,
            IpMismatchPolicy = IpMismatchPolicy.Reject, CreatedAt = DateTime.UtcNow
        };
        _db.Users.Add(user);
        await _db.SaveChangesAsync();

        SetUser(_currentUserId, isPlatformAdmin: false);

        var result = await _controller.GetUserMetrics(_currentUserId, CancellationToken.None);

        var contentResult = Assert.IsType<ContentResult>(result);
        Assert.Contains("No servers found", contentResult.Content!);
    }

    [Fact]
    public async Task GetUserMetrics_OtherUser_NonAdmin_ReturnsForbid()
    {
        SetUser(Guid.NewGuid(), isPlatformAdmin: false);

        var result = await _controller.GetUserMetrics(Guid.NewGuid(), CancellationToken.None);

        Assert.IsType<ForbidResult>(result);
    }

    [Fact]
    public async Task GetUserMetrics_PlatformAdmin_OtherUser_Succeeds()
    {
        var otherUserId = Guid.NewGuid();
        var user = new User
        {
            Id = otherUserId, Name = "Other", Email = $"other-{Guid.NewGuid():N}@test.com",
            PasswordHash = "hash",
            LicenseLevel = LicenseLevel.Level360,
            IpMismatchPolicy = IpMismatchPolicy.Reject, CreatedAt = DateTime.UtcNow
        };
        _db.Users.Add(user);
        await _db.SaveChangesAsync();

        SetUser(Guid.NewGuid(), isPlatformAdmin: true);

        var result = await _controller.GetUserMetrics(otherUserId, CancellationToken.None);

        var contentResult = Assert.IsType<ContentResult>(result);
        Assert.Contains("No servers found", contentResult.Content!);
    }
}
