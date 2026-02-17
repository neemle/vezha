using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Vezha.BusinessApi.Controllers;
using Vezha.Domain.Entities;
using Vezha.Domain.Enums;
using Xunit;

namespace Vezha.UnitTests.Services;

public class AuditControllerTests
{
    private readonly AuditController _controller;
    private readonly TestDbContext _db;
    private readonly Guid _userId = Guid.NewGuid();

    public AuditControllerTests()
    {
        var options = new DbContextOptionsBuilder<TestDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;
        _db = new TestDbContext(options);
        _controller = new AuditController(_db);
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

    [Fact]
    public async Task GetByCluster_ReturnsEmptyList_WhenNoLogs()
    {
        var clusterId = Guid.NewGuid();
        await SeedGrant(clusterId, _userId, ClusterRole.Viewer);

        var result = await _controller.GetByCluster(clusterId, null, null, 1, 50, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result);
        Assert.NotNull(okResult.Value);
    }

    [Fact]
    public async Task GetByCluster_WithNoGrant_ReturnsForbid()
    {
        var result = await _controller.GetByCluster(Guid.NewGuid(), null, null, 1, 50, CancellationToken.None);

        Assert.IsType<ForbidResult>(result);
    }

    [Fact]
    public async Task GetByCluster_ReturnsLogsForCluster()
    {
        var clusterId = Guid.NewGuid();
        await SeedGrant(clusterId, _userId, ClusterRole.Viewer);
        _db.AuditLogs.AddRange(
            new AuditLog
            {
                Id = Guid.NewGuid(), ClusterId = clusterId,
                ActorType = ActorType.User, ActorId = "user1",
                Action = AuditAction.Connect, ResourceType = "server",
                ResourceId = "srv1", CreatedAt = DateTime.UtcNow
            },
            new AuditLog
            {
                Id = Guid.NewGuid(), ClusterId = clusterId,
                ActorType = ActorType.System, ActorId = "system",
                Action = AuditAction.Disconnect, ResourceType = "server",
                ResourceId = "srv2", CreatedAt = DateTime.UtcNow.AddMinutes(-5)
            },
            new AuditLog
            {
                Id = Guid.NewGuid(), ClusterId = Guid.NewGuid(),
                ActorType = ActorType.User, ActorId = "other",
                Action = AuditAction.Join, ResourceType = "server",
                ResourceId = "srv3", CreatedAt = DateTime.UtcNow
            }
        );
        await _db.SaveChangesAsync();

        var result = await _controller.GetByCluster(clusterId, null, null, 1, 50, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result);
        var data = okResult.Value!;
        var total = (int)data.GetType().GetProperty("total")!.GetValue(data)!;
        Assert.Equal(2, total);
    }

    [Fact]
    public async Task GetByCluster_FiltersFromDate()
    {
        var clusterId = Guid.NewGuid();
        await SeedGrant(clusterId, _userId, ClusterRole.Viewer);
        var now = DateTime.UtcNow;
        _db.AuditLogs.AddRange(
            new AuditLog
            {
                Id = Guid.NewGuid(), ClusterId = clusterId,
                ActorType = ActorType.User, ActorId = "u",
                Action = AuditAction.Connect, ResourceType = "s", ResourceId = "1",
                CreatedAt = now.AddHours(-2)
            },
            new AuditLog
            {
                Id = Guid.NewGuid(), ClusterId = clusterId,
                ActorType = ActorType.User, ActorId = "u",
                Action = AuditAction.Disconnect, ResourceType = "s", ResourceId = "2",
                CreatedAt = now
            }
        );
        await _db.SaveChangesAsync();

        var result = await _controller.GetByCluster(clusterId, now.AddHours(-1), null, 1, 50, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result);
        var data = okResult.Value!;
        var total = (int)data.GetType().GetProperty("total")!.GetValue(data)!;
        Assert.Equal(1, total);
    }

    [Fact]
    public async Task GetByCluster_FiltersToDate()
    {
        var clusterId = Guid.NewGuid();
        await SeedGrant(clusterId, _userId, ClusterRole.Viewer);
        var now = DateTime.UtcNow;
        _db.AuditLogs.AddRange(
            new AuditLog
            {
                Id = Guid.NewGuid(), ClusterId = clusterId,
                ActorType = ActorType.User, ActorId = "u",
                Action = AuditAction.Connect, ResourceType = "s", ResourceId = "1",
                CreatedAt = now.AddHours(-2)
            },
            new AuditLog
            {
                Id = Guid.NewGuid(), ClusterId = clusterId,
                ActorType = ActorType.User, ActorId = "u",
                Action = AuditAction.Disconnect, ResourceType = "s", ResourceId = "2",
                CreatedAt = now
            }
        );
        await _db.SaveChangesAsync();

        var result = await _controller.GetByCluster(clusterId, null, now.AddHours(-1), 1, 50, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result);
        var data = okResult.Value!;
        var total = (int)data.GetType().GetProperty("total")!.GetValue(data)!;
        Assert.Equal(1, total);
    }

    [Fact]
    public async Task GetByCluster_AppliesPagination()
    {
        var clusterId = Guid.NewGuid();
        await SeedGrant(clusterId, _userId, ClusterRole.Viewer);
        for (int i = 0; i < 5; i++)
        {
            _db.AuditLogs.Add(new AuditLog
            {
                Id = Guid.NewGuid(), ClusterId = clusterId,
                ActorType = ActorType.User, ActorId = "u",
                Action = AuditAction.Connect, ResourceType = "s",
                ResourceId = i.ToString(), CreatedAt = DateTime.UtcNow.AddMinutes(-i)
            });
        }
        await _db.SaveChangesAsync();

        var result = await _controller.GetByCluster(clusterId, null, null, 2, 2, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result);
        var data = okResult.Value!;
        var total = (int)data.GetType().GetProperty("total")!.GetValue(data)!;
        var page = (int)data.GetType().GetProperty("page")!.GetValue(data)!;
        Assert.Equal(5, total);
        Assert.Equal(2, page);
    }

    [Fact]
    public async Task GetByCluster_PlatformAdmin_WithNoGrant_ReturnsOk()
    {
        SetUser(_userId, isPlatformAdmin: true);
        var clusterId = Guid.NewGuid();

        var result = await _controller.GetByCluster(clusterId, null, null, 1, 50, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result);
        Assert.NotNull(okResult.Value);
    }
}
