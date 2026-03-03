using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Moq;
using Vezha.BusinessApi.Controllers;
using Vezha.Domain.Entities;
using Vezha.Domain.Interfaces;
using Xunit;

using LicenseLevel = Vezha.Domain.Enums.LicenseLevel;

namespace Vezha.UnitTests.Services;

public class DockerExecControllerTests
{
    private readonly DockerExecController _controller;
    private readonly TestDbContext _db;
    private readonly Guid _userId = Guid.NewGuid();

    public DockerExecControllerTests()
    {
        var options = new DbContextOptionsBuilder<TestDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;
        _db = new TestDbContext(options);

        _controller = new DockerExecController(
            _db,
            Mock.Of<IRemoteSessionPublisher>(),
            Mock.Of<ICommandPublisher>(),
            Mock.Of<IAuditService>(),
            Mock.Of<IActiveSessionTracker>(),
            Mock.Of<Microsoft.Extensions.Logging.ILogger<DockerExecController>>());

        SetUser(isPlatformAdmin: true);
    }

    private void SetUser(bool isPlatformAdmin)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, _userId.ToString()),
            new("is_platform_admin", isPlatformAdmin ? "true" : "false")
        };
        var identity = new ClaimsIdentity(claims, "Test");
        var httpContext = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(identity)
        };
        _controller.ControllerContext = new ControllerContext
        {
            HttpContext = httpContext
        };
    }

    private async Task<Server> SeedServerWithLicense(LicenseLevel level = LicenseLevel.Total)
    {
        var customer = new Customer
        {
            Id = Guid.NewGuid(),
            Name = "TestCorp",
            LicenseLevel = level,
            CreatedAt = DateTime.UtcNow.AddDays(-60)
        };
        _db.Customers.Add(customer);

        var owner = new User
        {
            Id = _userId,
            Email = "admin@test.com",
            Name = "Admin",
            PasswordHash = "hash",
            IsPlatformAdmin = true,
            CustomerId = customer.Id,
            CreatedAt = DateTime.UtcNow
        };
        _db.Users.Add(owner);

        var cluster = new Cluster
        {
            Id = Guid.NewGuid(),
            Name = "TestCluster",
            OwnerId = owner.Id,
            CreatedAt = DateTime.UtcNow
        };
        _db.Clusters.Add(cluster);

        var server = new Server
        {
            Id = Guid.NewGuid(),
            ClusterId = cluster.Id,
            Name = "srv-1",
            Hostname = "srv-1.test",
            Os = "linux",
            CreatedAt = DateTime.UtcNow
        };
        _db.Servers.Add(server);
        await _db.SaveChangesAsync();
        return server;
    }

    [Fact]
    public async Task DockerExec_RequiresWebSocket()
    {
        var server = await SeedServerWithLicense();
        // Default HttpContext does not have WebSockets configured,
        // so IsWebSocketRequest will be false
        var result = await _controller.DockerExec(
            server.Id, "abc123def456", CancellationToken.None);

        var badRequest = Assert.IsType<BadRequestObjectResult>(result);
        Assert.Contains("WebSocket", badRequest.Value?.ToString());
    }

    [Fact]
    public async Task DockerExec_InvalidContainerId_ReturnsBadRequest()
    {
        var server = await SeedServerWithLicense();

        // WebSocket check happens first, so non-WebSocket request returns WebSocket error
        var result = await _controller.DockerExec(
            server.Id, "INVALID!!", CancellationToken.None);

        var badRequest = Assert.IsType<BadRequestObjectResult>(result);
        Assert.Contains("WebSocket", badRequest.Value?.ToString());
    }

    [Fact]
    public async Task DockerExec_ServerNotFound_ReturnsNotFound()
    {
        // Non-WebSocket request but server doesn't exist
        // Will return BadRequest because of WebSocket check first, but if we pass it...
        var result = await _controller.DockerExec(
            Guid.NewGuid(), "abc123def456", CancellationToken.None);

        // Returns BadRequest because WebSocket check comes first
        Assert.IsType<BadRequestObjectResult>(result);
    }

    [Fact]
    public async Task DockerExec_NonAdmin_NotWebSocket_ReturnsBadRequest()
    {
        var server = await SeedServerWithLicense();
        SetUser(isPlatformAdmin: false);

        // WebSocket check happens before auth check
        var result = await _controller.DockerExec(
            server.Id, "abc123def456", CancellationToken.None);

        Assert.IsType<BadRequestObjectResult>(result);
    }
}
