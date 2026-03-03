using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Moq;
using StackExchange.Redis;
using Vezha.BusinessApi.Controllers;
using Vezha.BusinessApi.Dtos;
using Vezha.Domain.Entities;
using Vezha.Domain.Enums;
using Vezha.Domain.Interfaces;
using Xunit;

namespace Vezha.UnitTests.Services;

public class ServersControllerTests
{
    private readonly ServersController _controller;
    private readonly TestDbContext _db;
    private readonly Guid _userId = Guid.NewGuid();

    public ServersControllerTests()
    {
        var options = new DbContextOptionsBuilder<TestDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;
        _db = new TestDbContext(options);
        _controller = new ServersController(_db, Mock.Of<IAuditService>(), Mock.Of<IConnectionMultiplexer>(), Mock.Of<ICommandPublisher>());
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
        _controller.ControllerContext = new ControllerContext
        {
            HttpContext = new DefaultHttpContext { User = new ClaimsPrincipal(identity) }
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

    private async Task<Server> SeedServer(Guid clusterId, string name = "web-01", string hostname = "web-01.prod")
    {
        await EnsureClusterExists(clusterId);
        var server = new Server
        {
            Id = Guid.NewGuid(), ClusterId = clusterId,
            Name = name, Hostname = hostname, Os = "linux",
            IngestMode = IngestMode.Active, CreatedAt = DateTime.UtcNow
        };
        _db.Servers.Add(server);
        await _db.SaveChangesAsync();
        return server;
    }

    private async Task EnsureClusterExists(Guid clusterId)
    {
        if (await _db.Clusters.FindAsync(clusterId) is not null) return;
        var customerId = Guid.NewGuid();
        var ownerId = Guid.NewGuid();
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
        await _db.SaveChangesAsync();
    }

    [Fact]
    public async Task GetByCluster_ReturnsEmptyList_WhenNoServers()
    {
        var clusterId = Guid.NewGuid();
        await SeedGrant(clusterId, _userId, ClusterRole.Viewer);

        var result = await _controller.GetByCluster(clusterId, null, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var servers = Assert.IsType<List<ServerResponse>>(okResult.Value);
        Assert.Empty(servers);
    }

    [Fact]
    public async Task GetByCluster_ReturnsFilteredServers()
    {
        var clusterId = Guid.NewGuid();
        await SeedGrant(clusterId, _userId, ClusterRole.Viewer);
        _db.Servers.AddRange(
            new Server
            {
                Id = Guid.NewGuid(), ClusterId = clusterId,
                Name = "web-01", Hostname = "web-01.prod", Os = "linux",
                IngestMode = IngestMode.Active, CreatedAt = DateTime.UtcNow
            },
            new Server
            {
                Id = Guid.NewGuid(), ClusterId = clusterId,
                Name = "web-02", Hostname = "web-02.prod", Os = "linux",
                IngestMode = IngestMode.Ignore, CreatedAt = DateTime.UtcNow
            },
            new Server
            {
                Id = Guid.NewGuid(), ClusterId = Guid.NewGuid(),
                Name = "other", Hostname = "other.dev", Os = "windows",
                IngestMode = IngestMode.Active, CreatedAt = DateTime.UtcNow
            }
        );
        await _db.SaveChangesAsync();

        var result = await _controller.GetByCluster(clusterId, null, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var servers = Assert.IsType<List<ServerResponse>>(okResult.Value);
        Assert.Equal(2, servers.Count);
    }

    [Fact]
    public async Task GetByCluster_WithSearch_FiltersResults()
    {
        var clusterId = Guid.NewGuid();
        await SeedGrant(clusterId, _userId, ClusterRole.Viewer);
        await SeedServer(clusterId, "web-01", "web-01.prod");
        await SeedServer(clusterId, "db-01", "db-01.prod");

        var result = await _controller.GetByCluster(clusterId, "web", CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var servers = Assert.IsType<List<ServerResponse>>(okResult.Value);
        Assert.Single(servers);
        Assert.Equal("web-01", servers[0].Name);
    }

    [Fact]
    public async Task GetById_ReturnsNotFound_WhenNotExists()
    {
        var result = await _controller.GetById(Guid.NewGuid(), CancellationToken.None);

        Assert.IsType<NotFoundResult>(result.Result);
    }

    [Fact]
    public async Task GetById_ReturnsServer_WhenExists()
    {
        var id = Guid.NewGuid();
        var clusterId = Guid.NewGuid();
        await EnsureClusterExists(clusterId);
        await SeedGrant(clusterId, _userId, ClusterRole.Viewer);
        _db.Servers.Add(new Server
        {
            Id = id, ClusterId = clusterId,
            Name = "db-01", Hostname = "db-01.prod", Os = "linux",
            PinnedIp = "1.2.3.4", PlatformPaused = false,
            IngestMode = IngestMode.Active, CreatedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();

        var result = await _controller.GetById(id, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var server = Assert.IsType<ServerResponse>(okResult.Value);
        Assert.Equal("db-01", server.Name);
        Assert.Equal("db-01.prod", server.Hostname);
        Assert.Equal("linux", server.Os);
        Assert.Equal("1.2.3.4", server.PinnedIp);
        Assert.Equal("Active", server.IngestMode);
    }

    [Fact]
    public async Task Update_ChangesName()
    {
        var clusterId = Guid.NewGuid();
        await SeedGrant(clusterId, _userId, ClusterRole.Admin);
        var server = await SeedServer(clusterId, "old-name");

        var result = await _controller.Update(server.Id, new UpdateServerRequest("new-name", null), CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var response = Assert.IsType<ServerResponse>(okResult.Value);
        Assert.Equal("new-name", response.Name);
    }

    [Fact]
    public async Task Update_ViewerRole_ReturnsForbid()
    {
        var clusterId = Guid.NewGuid();
        await SeedGrant(clusterId, _userId, ClusterRole.Viewer);
        var server = await SeedServer(clusterId);

        var result = await _controller.Update(server.Id, new UpdateServerRequest("new-name", null), CancellationToken.None);

        Assert.IsType<ForbidResult>(result.Result);
    }

    [Fact]
    public async Task TogglePause_SetsFlag()
    {
        var clusterId = Guid.NewGuid();
        await SeedGrant(clusterId, _userId, ClusterRole.Admin);
        var server = await SeedServer(clusterId);

        var result = await _controller.TogglePause(server.Id, new PauseServerRequest(true), CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var response = Assert.IsType<ServerResponse>(okResult.Value);
        Assert.True(response.PlatformPaused);
    }

    [Fact]
    public async Task TogglePause_ViewerRole_ReturnsForbid()
    {
        var clusterId = Guid.NewGuid();
        await SeedGrant(clusterId, _userId, ClusterRole.Viewer);
        var server = await SeedServer(clusterId);

        var result = await _controller.TogglePause(server.Id, new PauseServerRequest(true), CancellationToken.None);

        Assert.IsType<ForbidResult>(result.Result);
    }

    [Fact]
    public async Task Delete_RemovesServer()
    {
        var clusterId = Guid.NewGuid();
        await SeedGrant(clusterId, _userId, ClusterRole.Admin);
        var server = await SeedServer(clusterId);

        var result = await _controller.Delete(server.Id, CancellationToken.None);

        Assert.IsType<NoContentResult>(result);
        Assert.Null(await _db.Servers.FindAsync(server.Id));
    }

    [Fact]
    public async Task Delete_ViewerRole_ReturnsForbid()
    {
        var clusterId = Guid.NewGuid();
        await SeedGrant(clusterId, _userId, ClusterRole.Viewer);
        var server = await SeedServer(clusterId);

        var result = await _controller.Delete(server.Id, CancellationToken.None);

        Assert.IsType<ForbidResult>(result);
    }

    [Fact]
    public async Task GenerateJoinOtp_ReturnsNotFound_WhenClusterNotExists()
    {
        var result = await _controller.GenerateJoinOtp(Guid.NewGuid(), CancellationToken.None);

        Assert.IsType<NotFoundObjectResult>(result.Result);
    }

    [Fact]
    public async Task GenerateJoinOtp_ReturnsOtp_WhenClusterExists()
    {
        var clusterId = Guid.NewGuid();
        _db.Clusters.Add(new Cluster
        {
            Id = clusterId, OwnerId = Guid.NewGuid(), Name = "Test",
            CreatedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();
        await SeedGrant(clusterId, _userId, ClusterRole.Admin);

        var result = await _controller.GenerateJoinOtp(clusterId, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var response = Assert.IsType<GenerateOtpResponse>(okResult.Value);
        Assert.NotEmpty(response.Otp);
        Assert.Equal(6, response.Otp.Length);
        Assert.Null(response.ServerId);
        Assert.True(response.ExpiresAt > DateTime.UtcNow);
    }

    [Fact]
    public async Task GenerateJoinOtp_PersistsOtpRecord()
    {
        var clusterId = Guid.NewGuid();
        _db.Clusters.Add(new Cluster
        {
            Id = clusterId, OwnerId = Guid.NewGuid(), Name = "Test",
            CreatedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();
        await SeedGrant(clusterId, _userId, ClusterRole.Admin);

        await _controller.GenerateJoinOtp(clusterId, CancellationToken.None);

        var otp = await _db.EnrollmentOtps.FirstOrDefaultAsync(o => o.ClusterId == clusterId);
        Assert.NotNull(otp);
        Assert.Equal(OtpType.Join, otp.Type);
        Assert.NotEmpty(otp.OtpHash);
    }

    [Fact]
    public async Task GenerateReconnectOtp_ReturnsNotFound_WhenServerNotExists()
    {
        var result = await _controller.GenerateReconnectOtp(Guid.NewGuid(), CancellationToken.None);

        Assert.IsType<NotFoundObjectResult>(result.Result);
    }

    [Fact]
    public async Task GenerateReconnectOtp_ReturnsOtp_WhenServerExists()
    {
        var serverId = Guid.NewGuid();
        var clusterId = Guid.NewGuid();
        _db.Servers.Add(new Server
        {
            Id = serverId, ClusterId = clusterId,
            Name = "srv-01", Hostname = "srv-01.prod", Os = "linux",
            CreatedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();
        await SeedGrant(clusterId, _userId, ClusterRole.Admin);

        var result = await _controller.GenerateReconnectOtp(serverId, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var response = Assert.IsType<GenerateOtpResponse>(okResult.Value);
        Assert.NotEmpty(response.Otp);
        Assert.Equal(6, response.Otp.Length);
        Assert.Equal(serverId, response.ServerId);
    }

    [Fact]
    public async Task GenerateReconnectOtp_PersistsReconnectOtpRecord()
    {
        var serverId = Guid.NewGuid();
        var clusterId = Guid.NewGuid();
        _db.Servers.Add(new Server
        {
            Id = serverId, ClusterId = clusterId,
            Name = "srv-01", Hostname = "srv-01.prod", Os = "linux",
            CreatedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();
        await SeedGrant(clusterId, _userId, ClusterRole.Admin);

        await _controller.GenerateReconnectOtp(serverId, CancellationToken.None);

        var otp = await _db.EnrollmentOtps.FirstOrDefaultAsync(o => o.ServerId == serverId);
        Assert.NotNull(otp);
        Assert.Equal(OtpType.Reconnect, otp.Type);
        Assert.Equal(clusterId, otp.ClusterId);
    }

    [Fact]
    public async Task GetByCluster_WithNoGrant_ReturnsForbid()
    {
        var result = await _controller.GetByCluster(Guid.NewGuid(), null, CancellationToken.None);

        Assert.IsType<ForbidResult>(result.Result);
    }

    [Fact]
    public async Task GenerateJoinOtp_ViewerRole_ReturnsForbid()
    {
        var clusterId = Guid.NewGuid();
        _db.Clusters.Add(new Cluster
        {
            Id = clusterId, OwnerId = Guid.NewGuid(), Name = "Test",
            CreatedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();
        await SeedGrant(clusterId, _userId, ClusterRole.Viewer);

        var result = await _controller.GenerateJoinOtp(clusterId, CancellationToken.None);

        Assert.IsType<ForbidResult>(result.Result);
    }

    [Fact]
    public async Task GenerateReconnectOtp_ViewerRole_ReturnsForbid()
    {
        var serverId = Guid.NewGuid();
        var clusterId = Guid.NewGuid();
        _db.Servers.Add(new Server
        {
            Id = serverId, ClusterId = clusterId,
            Name = "srv-01", Hostname = "srv-01.prod", Os = "linux",
            CreatedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();
        await SeedGrant(clusterId, _userId, ClusterRole.Manager);

        var result = await _controller.GenerateReconnectOtp(serverId, CancellationToken.None);

        Assert.IsType<ForbidResult>(result.Result);
    }
}
